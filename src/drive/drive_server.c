/* Poll idle loopback connections, close those idle too long, and dispatch readable sockets
 * to four workers. */
#define _GNU_SOURCE
#include "base/loop.h"
#include "base/thread.h"
#include "drive/drive_internal.h"
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h> // IWYU pragma: keep -- struct timeval; musl defines it in bits/alltypes.h.
#include <sys/types.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#include <bits/pthreadtypes.h>
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    DRIVE_STACK = 32 * 1024,
    DRIVE_WAKE = 0,
    DRIVE_LISTEN,
    DRIVE_CLIENT,
    DRIVE_POLL_CAP = DRIVE_CLIENT + DRIVE_CONNECTIONS,
    DRIVE_FD_BUDGET =
        DRIVE_CONNECTIONS + DRIVE_WORKERS * (2 * DRIVE_COPY_DEPTH + DRIVE_DELETE_DEPTH) + 16,
};

struct drive_listener {
    const struct drive_shares *shares;
    struct drive_worker *worker;
    int fd;
};

struct drive_job {
    int slot, fd;
};

static struct drive_worker drive_workers[DRIVE_WORKERS];

static int send_job(int fd, const struct drive_job *job)
{
    ssize_t n;
    do {
        n = send(fd, job, sizeof *job, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    return n == sizeof *job;
}

static int recv_job(int fd, struct drive_job *job)
{
    ssize_t n;
    do {
        n = read(fd, job, sizeof *job);
    } while (n < 0 && errno == EINTR);
    return n == sizeof *job;
}

static void *serve_worker(void *arg)
{
    const struct drive_listener *listener = arg;
    struct drive_job job;
    while (recv_job(listener->fd, &job)) {
        if (!drive_connection(listener->worker, job.fd, listener->shares))
            job.fd = -1;
        if (!send_job(listener->fd, &job))
            break;
    }
    shutdown(listener->fd, SHUT_RDWR);
    return NULL;
}

/* A free slot has no client; an idle one is polled; a busy one is with a worker (fd -1). */
struct drive_poller {
    struct pollfd fds[DRIVE_POLL_CAP];
    int clients[DRIVE_POLL_CAP];
    uint64_t idle_since[DRIVE_POLL_CAP];
    unsigned active;
    int idle_ms;
};

/* A peer that stops reading or writing mid-request releases its worker after the deadline. */
static void set_deadlines(int fd, int idle_ms)
{
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct timeval in bits/alltypes.h.
    const struct timeval tv = {
        .tv_sec = idle_ms / 1000,
        .tv_usec = (long)(idle_ms % 1000) * 1000,
    };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int free_slot(const struct drive_poller *p)
{
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++)
        if (p->clients[i] < 0)
            return i;
    return -1;
}

static void park(struct drive_poller *p, int slot, int fd)
{
    p->fds[slot].fd = p->clients[slot] = fd;
    p->idle_since[slot] = loop_now();
}

/* Milliseconds until the first idle slot's deadline, or -1 with none idle. */
static int next_expiry(const struct drive_poller *p)
{
    uint64_t now = loop_now(), first = UINT64_MAX;
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++) {
        uint64_t due = p->idle_since[i] + (uint64_t)p->idle_ms;
        if (p->fds[i].fd >= 0 && due < first)
            first = due;
    }
    if (first == UINT64_MAX)
        return -1;
    return first <= now ? 0 : (int)(first - now);
}

/* Close idle slots past their deadline. Only call after polling every slot, so a slot that
 * waited for a worker with a request pending shows as readable and stays. */
static void expire_idle(struct drive_poller *p)
{
    uint64_t now = loop_now();
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++) {
        if (p->fds[i].fd < 0 || p->fds[i].revents || p->idle_since[i] + (uint64_t)p->idle_ms > now)
            continue;
        close(p->clients[i]);
        p->fds[i].fd = p->clients[i] = -1;
    }
}

static int finish_job(struct drive_poller *p, int channel)
{
    struct drive_job done;
    if (!recv_job(channel, &done))
        return EIO;
    p->active--;
    if (done.fd < 0)
        close(p->clients[done.slot]);
    park(p, done.slot, done.fd);
    return 0;
}

static int dispatch(struct drive_poller *p, int channel)
{
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP && p->active < DRIVE_WORKERS; i++) {
        if (!p->fds[i].revents)
            continue;
        const struct drive_job job = {.slot = i, .fd = p->clients[i]};
        if (!send_job(channel, &job))
            return EIO;
        p->fds[i].fd = -1;
        p->active++;
    }
    return 0;
}

static int accept_client(struct drive_poller *p, int listen_fd, int slot)
{
    int fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
    if (fd >= 0) {
        set_deadlines(fd, p->idle_ms);
        park(p, slot, fd);
    } else if (errno != EINTR && errno != ECONNABORTED && errno != EAGAIN) {
        return errno;
    }
    return 0;
}

static int poll_connections(struct drive_poller *p, int listen_fd, int channel)
{
    for (int i = 0; i < DRIVE_POLL_CAP; i++)
        p->fds[i] = (struct pollfd){.fd = -1, .events = POLLIN};
    p->fds[DRIVE_WAKE].fd = channel;
    for (;;) {
        int slot = free_slot(p);
        int has_worker = p->active < DRIVE_WORKERS;
        p->fds[DRIVE_LISTEN].fd = slot < 0 ? -1 : listen_fd;
        int wait = has_worker ? next_expiry(p) : -1;
        if (poll(p->fds, has_worker ? DRIVE_POLL_CAP : 1, wait) < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        int rc = p->fds[DRIVE_WAKE].revents ? finish_job(p, channel) : 0;
        if (!rc && has_worker)
            rc = dispatch(p, channel);
        if (rc)
            return rc;
        if (!has_worker)
            continue;
        expire_idle(p);
        rc = p->fds[DRIVE_LISTEN].revents ? accept_client(p, listen_fd, slot) : 0;
        if (rc)
            return rc;
    }
}

static void raise_fd_limit(void)
{
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_cur >= DRIVE_FD_BUDGET)
        return;
    limit.rlim_cur = limit.rlim_max < DRIVE_FD_BUDGET ? limit.rlim_max : DRIVE_FD_BUDGET;
    (void)setrlimit(RLIMIT_NOFILE, &limit);
}

int drive_server(int listen_fd, const struct drive_shares *shares, int idle_ms)
{
    raise_fd_limit();
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel))
        return errno;
    struct drive_listener listeners[DRIVE_WORKERS];
    pthread_t threads[DRIVE_WORKERS];
    struct drive_poller poller = {.idle_ms = idle_ms};
    int *clients = poller.clients;
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++)
        clients[i] = -1;
    unsigned n = 0;
    int rc = 0;
    for (; n < DRIVE_WORKERS; n++) {
        listeners[n] = (struct drive_listener){shares, &drive_workers[n], channel[1]};
        rc = thread_start(&threads[n], DRIVE_STACK, serve_worker, &listeners[n]);
        if (rc)
            break;
    }
    if (!rc)
        rc = poll_connections(&poller, listen_fd, channel[0]);
    shutdown(channel[0], SHUT_RDWR);
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++)
        if (clients[i] >= 0)
            shutdown(clients[i], SHUT_RDWR);
    for (unsigned i = 0; i < n; i++)
        pthread_join(threads[i], NULL);
    for (int i = DRIVE_CLIENT; i < DRIVE_POLL_CAP; i++)
        if (clients[i] >= 0)
            close(clients[i]);
    close(channel[0]);
    close(channel[1]);
    return rc;
}

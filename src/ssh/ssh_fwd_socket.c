/* Create each forwarding socket in a short-lived child running as the mapped account.
 * Follows Tailscale v1.104.7 ssh/tailssh, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include "base/sock.h"
#include "base/stream.h"
#include "ssh/ssh_forward_internal.h"
#include "ssh/ssh_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h> // IWYU pragma: keep -- libc defines iovec in a private header.
#include <sys/un.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#include <linux/prctl.h>
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    FORWARD_TIMEOUT_MS = 15000,
    FORWARD_BACKLOG = 4
};

static int switch_account(const struct ssh_grant *g)
{
    struct passwd user;
    char scratch[SSH_USER_SCRATCH];
    if (ssh_user_lookup(g->local_user, &user, scratch) || user.pw_uid != g->uid ||
        user.pw_gid != g->gid || strcmp(user.pw_name, g->account) != 0 ||
        (geteuid() && (geteuid() != g->uid || getegid() != g->gid))) {
        errno = EACCES;
        return -1;
    }
    return geteuid() ? 0 : ssh_become(g);
}
static int tcp_socket(const struct addrinfo *a, int listener)
{
    int fd = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0)
        return -1;
    int failed;
    if (listener) {
        const int one = 1;
        failed = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
            bind(fd, a->ai_addr, a->ai_addrlen) || listen(fd, FORWARD_BACKLOG);
    } else
        failed = connect(fd, a->ai_addr, a->ai_addrlen);
    if (!failed && !fcntl(fd, F_SETFL, O_NONBLOCK))
        return fd;
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}
static int tcp_open(const struct ssh_forward_job *job)
{
    int listener = job->kind == SSH_FWD_TCP_LISTEN;
    if (listener && geteuid() && job->port && job->port < 1024) {
        errno = EACCES;
        return -1;
    }
    char port[6];
    fmt(port, sizeof port, "%u", (unsigned)job->port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC,
                             .ai_socktype = SOCK_STREAM,
                             .ai_flags = AI_NUMERICSERV | (listener ? AI_PASSIVE : 0)};
    const char *name = job->name;
    if (listener && !strcmp(name, "localhost"))
        name = "127.0.0.1";
    struct addrinfo *addresses;
    int rc = getaddrinfo(*name ? name : NULL, port, &hints, &addresses);
    if (rc) {
        if (rc != EAI_SYSTEM)
            errno = ENOENT;
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *a = addresses; a && fd < 0; a = a->ai_next)
        fd = tcp_socket(a, listener);
    int error = errno;
    freeaddrinfo(addresses);
    errno = error;
    return fd;
}
static int unix_listen(const char *path)
{
    struct sockaddr_un addr;
    socklen_t len = sock_unix_address(&addr, path);
    if (!len)
        return -1;
    struct stat st;
    if (!lstat(path, &st) && S_ISSOCK(st.st_mode) && st.st_uid == geteuid())
        (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    umask(0177);
    if (!bind(fd, (const struct sockaddr *)&addr, len)) {
        if (!listen(fd, FORWARD_BACKLOG))
            return fd;
        int error = errno;
        (void)unlink(path);
        errno = error;
    }
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}
/* A session user can replace their directory. Pin it before unlinking the socket. */
void ssh_forward_agent_unlink(const char *path)
{
    char dir[SOCK_UNIX_PATH_MAX];
    size_t n = (size_t)(strrchr(path, '/') - path);
    memcpy(dir, path, n);
    dir[n] = 0;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        (void)unlinkat(fd, "agent.sock", 0);
        close(fd);
        (void)rmdir(dir);
    }
}
static int agent_open(const char *path)
{
    int parent = open("/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0)
        return -1;
    struct stat st;
    if (fstat(parent, &st) || st.st_uid || !(st.st_mode & S_ISVTX)) {
        close(parent);
        errno = EACCES;
        return -1;
    }
    char dir[SOCK_UNIX_PATH_MAX];
    size_t n = (size_t)(strrchr(path, '/') - path);
    memcpy(dir, path, n);
    dir[n] = 0;
    int made = mkdirat(parent, dir + sizeof "/tmp/" - 1, 0700);
    int error = errno;
    close(parent);
    if (made) {
        errno = error;
        return -1;
    }
    int fd = unix_listen(path);
    if (fd < 0) {
        error = errno;
        (void)rmdir(dir);
        errno = error;
    }
    return fd;
}
static void report_result(int pipe, int fd, int error)
{
    // NOLINTNEXTLINE(misc-include-cleaner) -- sys/uio.h provides iovec through libc's private header.
    struct iovec iov = {&error, sizeof error};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(sizeof fd)];
    } control = {0};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (fd >= 0) {
        msg.msg_control = control.data;
        msg.msg_controllen = sizeof control.data;
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(cmsg), &fd, sizeof fd);
    }
    (void)sendmsg(pipe, &msg, MSG_NOSIGNAL);
}
static int read_result(int pipe, int *error)
{
    // NOLINTNEXTLINE(misc-include-cleaner) -- sys/uio.h provides iovec through libc's private header.
    struct iovec iov = {error, sizeof *error};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control.data,
                         .msg_controllen = sizeof control.data};
    if (recvmsg(pipe, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT) != sizeof *error) {
        *error = EIO;
        return -1;
    }
    const struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int)))
        return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof fd);
    return fd;
}
static void complete(struct ssh_forward_job *job)
{
    struct ssh_conn *c = container_of(job, struct ssh_conn, forward_job);
    loop_close(&job->io);
    loop_timer_stop(&job->timer);
    /* Only a Unix dial's helper outlives its result, as the relay; any other has nothing
     * left to do, so killing it first keeps the reap from waiting on it. */
    if (job->pid && (job->kind != SSH_FWD_UNIX_DIAL || job->result < 0)) {
        loop_child_kill(job->pid);
        job->pid = 0;
    }
    job->ready = 1;
    ssh_conn_wake(c);
}
static void ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct ssh_forward_job *job = container_of(io, struct ssh_forward_job, io);
    job->result = read_result(io->fd, &job->error);
    complete(job);
}
static void expired(struct loop_timer *timer)
{
    struct ssh_forward_job *job = container_of(timer, struct ssh_forward_job, timer);
    (void)kill(job->pid, SIGKILL);
    job->error = ETIMEDOUT;
    complete(job);
}
void ssh_forward_job_close(struct ssh_forward_job *job)
{
    if (!job->kind)
        return;
    if (job->pid) {
        loop_child_kill(job->pid);
        job->pid = 0;
        if (!job->ready)
            job->result = read_result(job->io.fd, &job->error);
    }
    if (job->result >= 0) {
        close(job->result);
        if (job->kind == SSH_FWD_AGENT)
            ssh_forward_agent_unlink(job->name);
    }
    loop_close(&job->io);
    loop_timer_stop(&job->timer);
    job->kind = SSH_FWD_UNUSED;
}
static void relay_bytes(const int fds[2])
{
    struct stream_buffer buffers[2] = {0};
    unsigned eof = 0;
    while (eof != 3) {
        struct pollfd pollers[2];
        for (unsigned i = 0; i < 2; i++) {
            short events = (short)((!(eof & (1u << i)) && !buffers[i].used ? POLLIN : 0) |
                                   (buffers[i ^ 1u].used ? POLLOUT : 0));
            pollers[i] = (struct pollfd){.fd = events ? fds[i] : -1, .events = events};
        }
        if (poll(pollers, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        for (unsigned i = 0; i < 2; i++) {
            if (eof & (1u << i))
                continue;
            short src = pollers[i].revents, dst = pollers[i ^ 1u].revents;
            uint32_t events = (src & (POLLIN | POLLHUP | POLLERR) ? STREAM_READ : 0) |
                (dst & (POLLOUT | POLLHUP | POLLERR) ? STREAM_WRITE : 0);
            int rc = stream_copy(&buffers[i], fds[i], fds[i ^ 1u], events);
            if (rc < 0)
                return;
            if (rc > 0) {
                (void)shutdown(fds[i ^ 1u], SHUT_WR);
                eof |= 1u << i;
            }
        }
    }
}
static void relay_unix(int pipe, const char *path)
{
    int fd = sock_unix_connect(path);
    if (fd < 0)
        return;
    struct pollfd poller = {.fd = fd, .events = POLLOUT};
    int rc = poll(&poller, 1, FORWARD_TIMEOUT_MS);
    if (rc <= 0) {
        if (!rc)
            errno = ETIMEDOUT;
        return;
    }
    errno = sock_connect_result(fd);
    if (errno)
        return;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
        return;
    report_result(pipe, pair[0], 0);
    close(pipe);
    close(pair[0]);
    relay_bytes((int[2]){fd, pair[1]});
    _exit(0);
}
static _Noreturn void opener(struct ssh_conn *c, int pipe, pid_t parent)
{
    proc_close_inherited(pipe);
    struct ssh_forward_job *job = &c->forward_job;
    int fd = -1;
    if (!switch_account(&c->grant)) {
        if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) || getppid() != parent)
            _exit(1);
        switch (job->kind) {
        case SSH_FWD_AGENT:
            fd = agent_open(job->name);
            break;
        case SSH_FWD_UNIX_LISTEN:
            fd = unix_listen(job->name);
            break;
        case SSH_FWD_UNIX_DIAL:
            relay_unix(pipe, job->name);
            break;
        default:
            fd = tcp_open(job);
            break;
        }
    }
    report_result(pipe, fd, fd < 0 ? errno : 0);
    _exit(0);
}
int ssh_forward_job_start(struct ssh_conn *c)
{
    struct ssh_forward_job *job = &c->forward_job;
    int pair[2];
    job->result = -1;
    job->ready = 0;
    job->pid = 0;
    job->io.fd = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return -1;
    pid_t parent = getpid(), pid = fork();
    if (!pid) {
        close(pair[0]);
        opener(c, pair[1], parent);
    }
    close(pair[1]);
    job->io = (struct loop_fd){.fd = pair[0], .events = EPOLLIN, .cb = ready};
    if (pid < 0)
        return -1;
    job->pid = pid;
    if (loop_add(&job->io))
        return -1;
    job->timer.cb = expired;
    loop_timer_set(&job->timer, FORWARD_TIMEOUT_MS);
    return 0;
}

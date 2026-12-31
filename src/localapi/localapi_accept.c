#define _GNU_SOURCE
/* The LocalAPI socket and its fixed table of connections: accepting a client
 * into a slot, by uid, evicting an idle one when the table is full. */
#include "base/feature.h"
#include "base/loop.h"
#include "base/sock.h"
#include "localapi/localapi.h"
#include "localapi/localapi_c2n.h"
#include "localapi/localapi_conn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

enum {
    LOCALAPI_SLOTS_MAX = LOCALAPI_CONNS_MAX + UTS_HAS_TAILDROP * LOCALAPI_FILE_WAITERS
};
static struct localapi_req localapi_conns[LOCALAPI_SLOTS_MAX];
/* Only visit the extra slots once active long polls have needed them. */
static unsigned localapi_slots = LOCALAPI_CONNS_MAX;
static struct loop_fd localapi_listener = {.fd = -1};
static char localapi_socket_path[SOCK_UNIX_PATH_MAX];
static struct localapi_req *localapi_remote_conns[LOCALAPI_REMOTE_MAX];

#ifndef UTS_OMIT_REMOTECONFIG
struct localapi_req *localapi_remote_conn_open(int fd, uint64_t deadline)
{
    for (unsigned i = 0; i < LOCALAPI_REMOTE_MAX; i++) {
        if (localapi_remote_conns[i])
            continue;
        struct localapi_req *c =
            mmap(NULL, sizeof *c, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (c == MAP_FAILED)
            return NULL;
        c->remote_deadline = deadline;
        if (localapi_conn_open(c, fd, (uid_t)-1)) {
            munmap(c, sizeof *c);
            return NULL;
        }
        localapi_remote_conns[i] = c;
        return c;
    }
    return NULL;
}

void localapi_remote_conn_close(struct localapi_req *c)
{
    for (unsigned i = 0; i < LOCALAPI_REMOTE_MAX; i++)
        if (localapi_remote_conns[i] == c)
            localapi_remote_conns[i] = NULL;
    if (c->mode != LOCALAPI_MODE_FREE)
        localapi_conn_close(c);
    munmap(c, sizeof *c);
}
#endif

int localapi_is_socket(const char *path)
{
    struct stat a, b;
    return !strcmp(path, localapi_socket_path) ||
        (!sock_unix_abstract(localapi_socket_path) && !stat(path, &a) &&
         !stat(localapi_socket_path, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
}

static unsigned slot_count(void)
{
    return UTS_HAS_TAILDROP ? localapi_slots : LOCALAPI_CONNS_MAX;
}

void localapi_stream_each(enum localapi_subscription subscription,
                          void (*visit)(struct localapi_req *, const void *), const void *ctx)
{
    for (unsigned i = 0; UTS_HAS_REMOTECONFIG && i < LOCALAPI_REMOTE_MAX; i++) {
        struct localapi_req *c = localapi_remote_conns[i];
        if (c && c->mode == LOCALAPI_MODE_SUBSCRIBED && c->subscription == subscription)
            visit(c, ctx);
    }
    for (unsigned i = 0; i < slot_count(); i++) {
        struct localapi_req *c = &localapi_conns[i];
        if (c->mode != LOCALAPI_MODE_SUBSCRIBED || c->exchange.head_only ||
            c->subscription != subscription)
            continue;
        visit(c, ctx);
    }
}

static int file_waiting(const struct localapi_req *c)
{
    return UTS_HAS_TAILDROP && c->mode == LOCALAPI_MODE_DEFERRED && c->exchange.route &&
        c->exchange.route->serve == localapi_serve_files;
}

uint64_t localapi_deadline(const struct localapi_req *r)
{
    return localapi_conn_deadline(r);
}

#ifndef UTS_OMIT_REMOTECONFIG
void localapi_remote_conn_expire(struct localapi_req *c)
{
    if (c->mode == LOCALAPI_MODE_SUBSCRIBED)
        localapi_watch_cancel(c);
    else if (c->mode == LOCALAPI_MODE_DEFERRED && !file_waiting(c))
        localapi_conn_close(c);
}
#endif

/* The slot for a new client of uid, or NULL to refuse it. Each non-root uid
 * holds at most half the ordinary slots. Long polls have their own budget.
 * Slot zero is reserved for root. A full table evicts the longest-idle client,
 * but never one that may write for a newcomer that may not. */
static struct localapi_req *pick_slot(uid_t uid)
{
    unsigned owned = 0;
    for (unsigned i = 0; i < slot_count(); i++)
        if (localapi_conns[i].mode != LOCALAPI_MODE_FREE && localapi_conns[i].uid == uid &&
            !file_waiting(&localapi_conns[i]))
            owned++;
    unsigned ordinary = uid && localapi_conns[0].mode == LOCALAPI_MODE_FREE;
    if (UTS_HAS_TAILDROP)
        for (unsigned i = 0; i < slot_count(); i++)
            if (localapi_conns[i].mode != LOCALAPI_MODE_FREE && !file_waiting(&localapi_conns[i]))
                ordinary++;
    if (!UTS_HAS_TAILDROP || ordinary < LOCALAPI_CONNS_MAX) {
        for (unsigned i = 0; i < slot_count(); i++)
            if (localapi_conns[i].mode == LOCALAPI_MODE_FREE &&
                localapi_slot_allowed(uid, i, owned, LOCALAPI_CONNS_MAX))
                return &localapi_conns[i];
        if (UTS_HAS_TAILDROP && localapi_slots < LOCALAPI_SLOTS_MAX &&
            localapi_slot_allowed(uid, localapi_slots, owned, LOCALAPI_CONNS_MAX))
            return &localapi_conns[localapi_slots++];
    }
    int only_owned =
        owned >= LOCALAPI_CONNS_MAX / 2 || (uid && localapi_conns[0].mode == LOCALAPI_MODE_FREE);
    int writer = localapi_uid_may_write(uid);
    struct localapi_req *idle = NULL, *nonroot = NULL;
    for (unsigned i = uid != 0; i < slot_count(); i++) {
        struct localapi_req *c = &localapi_conns[i];
        if (c->mode == LOCALAPI_MODE_FREE || c->mode == LOCALAPI_MODE_DEFERRED ||
            (c->uid != uid && !writer && localapi_uid_may_write(c->uid)))
            continue;
        if (c->mode != LOCALAPI_MODE_SUBSCRIBED && (!only_owned || c->uid == uid) &&
            (!idle || c->last_active < idle->last_active))
            idle = c;
        /* As a last resort root can displace a non-root watcher. */
        if (!uid && c->uid && (!nonroot || c->last_active < nonroot->last_active))
            nonroot = c;
    }
    return idle ? idle : nonroot;
}

static void on_accept(struct loop_fd *lf, uint32_t revents)
{
    (void)revents;
    for (;;) {
        int fd = accept4(lf->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
            return;
        struct ucred cred;
        socklen_t cred_len = sizeof cred;
        struct localapi_req *c = NULL;
        if (!getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len))
            c = pick_slot(cred.uid);
        if (!c) {
            close(fd);
            continue;
        }
        if (c->mode != LOCALAPI_MODE_FREE)
            localapi_conn_close(c);
        if (localapi_conn_open(c, fd, cred.uid))
            close(fd);
        else if (UTS_HAS_TAILDROP)
            c->lf.cb(&c->lf, EPOLLIN);
    }
}

int localapi_listen(const char *path)
{
    size_t n = strlen(path);
    if (n >= sizeof localapi_socket_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = sock_unix_listen(path);
    if (fd < 0)
        return -1;
    localapi_listener = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = on_accept};
    if (loop_add(&localapi_listener)) {
        int error = errno;
        close(fd);
        localapi_listener.fd = -1;
        if (!sock_unix_abstract(path))
            unlink(path);
        errno = error;
        return -1;
    }
    memcpy(localapi_socket_path, path, n + 1);
    return 0;
}

void localapi_close(void)
{
    localapi_c2n_remote_release();
    localapi_dial_close();
    for (unsigned i = 0; i < slot_count(); i++)
        if (localapi_conns[i].mode != LOCALAPI_MODE_FREE)
            localapi_conn_close(&localapi_conns[i]);
    if (UTS_HAS_TAILDROP)
        localapi_slots = LOCALAPI_CONNS_MAX;
    if (localapi_listener.fd < 0)
        return;
    loop_del(&localapi_listener);
    close(localapi_listener.fd);
    localapi_listener.fd = -1;
    if (!sock_unix_abstract(localapi_socket_path))
        unlink(localapi_socket_path);
}

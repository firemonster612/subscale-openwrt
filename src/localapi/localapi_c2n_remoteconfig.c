/* Present the LocalAPI dispatcher as a bounded, single-response c2n transport.
 * Ported from Tailscale feature/remoteconfig.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control.h"
#include "localapi/localapi_c2n.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

enum {
    REMOTE_REPLY_CHUNK = 4096,
    REMOTE_POST_TIMEOUT_MS = 60000
};
struct remote_request {
    struct loop_fd reader;
    struct loop_timer timeout;
    struct localapi_req *client;
    uint64_t deadline;
    size_t start, len;
    uint8_t posting;
    char url[CONTROL_PING_URL_MAX], piece[REMOTE_REPLY_CHUNK];
};
static struct remote_request localapi_remote[LOCALAPI_REMOTE_MAX];

static void release(struct remote_request *r)
{
    loop_timer_stop(&r->timeout);
    loop_close(&r->reader);
    localapi_remote_conn_close(r->client);
    r->client = NULL;
}

void localapi_c2n_remote_release(void)
{
    for (unsigned i = 0; i < LOCALAPI_REMOTE_MAX; i++) {
        struct remote_request *r = &localapi_remote[i];
        if (!r->client)
            continue;
        control_noise_cancel(r);
        release(r);
    }
}

static void posted(void *ctx, unsigned status, const char *body, size_t len)
{
    (void)body;
    (void)len;
    if (!status)
        log_printf("remote config reply to control failed");
    release(ctx);
}

static size_t read_reply(void *ctx, size_t offset, const char **data)
{
    struct remote_request *r = ctx;
    if (offset < r->start || offset > r->start + r->len)
        return SIZE_MAX;
    if (offset == r->start + r->len) {
        ssize_t n;
        do {
            n = read(r->reader.fd, r->piece, sizeof r->piece);
        } while (n < 0 && errno == EINTR);
        if (n < 0 && errno == EAGAIN)
            return loop_mod(&r->reader, r->reader.events) ? SIZE_MAX : CONTROL_POST_WAIT;
        if (n < 0)
            return SIZE_MAX;
        r->start = offset;
        r->len = (size_t)n;
    }
    *data = r->piece + (offset - r->start);
    return r->len - (offset - r->start);
}

static void reply_ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct remote_request *r = container_of(f, struct remote_request, reader);
    if (r->posting) {
        control_noise_post_resume(r);
        return;
    }
    uint64_t now = loop_now();
    const struct control_rpc rpc = {
        .method = "POST",
        .path = r->url,
        .style = CONTROL_REQUEST_RAW,
        .read = read_reply,
        .timeout_ms = REMOTE_POST_TIMEOUT_MS + (r->deadline > now ? r->deadline - now : 0),
    };
    r->posting = 1;
    if (control_noise_post(&rpc, posted, r))
        posted(r, 0, NULL, 0);
}

static void timed_out(struct loop_timer *timer)
{
    struct remote_request *r = container_of(timer, struct remote_request, timeout);
    localapi_remote_conn_expire(r->client);
}

static int start(struct remote_request *r, const uint8_t *request, size_t n, uint64_t timeout,
                 const char *url)
{
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd))
        return -1;
    /* Bound kernel buffering as well as the userspace piece. Linux doubles SO_SNDBUF. */
    const int socket_buffer = 8192;
    r->reader = (struct loop_fd){.fd = fd[1], .events = EPOLLIN | EPOLLONESHOT, .cb = reply_ready};
    r->deadline = loop_now() + timeout;
    if (!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &socket_buffer, sizeof socket_buffer) &&
        send(fd[1], request, n, MSG_NOSIGNAL) == (ssize_t)n && !loop_add(&r->reader))
        r->client = localapi_remote_conn_open(fd[0], r->deadline);
    if (!r->client) {
        close(fd[0]);
        loop_close(&r->reader);
        return -1;
    }
    fmt_copy(r->url, sizeof r->url, url);
    r->posting = 0;
    r->start = r->len = 0;
    r->timeout.cb = timed_out;
    loop_timer_set(&r->timeout, timeout);
    return 0;
}

int localapi_c2n_remote_start(const uint8_t *request, size_t n, uint64_t timeout, const char *url)
{
    for (unsigned i = 0; i < LOCALAPI_REMOTE_MAX; i++)
        if (!localapi_remote[i].client)
            return start(&localapi_remote[i], request, n, timeout, url);
    return -1;
}

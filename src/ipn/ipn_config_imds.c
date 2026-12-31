/* Fetch EC2 user-data with the v1.104.7 conffile token flow.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "ipn/ipn_config_imds.h"
#include "base/ascii.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "proto/http1.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    IMDS_TIMEOUT_MS = 30000, /* Go's default HTTP dial timeout, also bounding response I/O */
    IMDS_TOKEN_MAX = 512
};

struct imds_socket {
    uint64_t deadline;
    int fd;
};

struct imds_body {
    char *buf;
    size_t cap, len;
};

static int wait_socket(const struct imds_socket *socket, short events)
{
    struct pollfd ready = {.fd = socket->fd, .events = events};
    return loop_poll_until(&ready, 1, socket->deadline) < 0 ? -1 : 0;
}

static int send_head(void *ctx, const uint8_t *head, size_t n)
{
    const struct imds_socket *socket = ctx;
    while (n && !wait_socket(socket, POLLOUT)) {
        ssize_t sent = send(socket->fd, head, n, MSG_NOSIGNAL);
        if (sent < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (sent <= 0)
            return -1;
        head += sent;
        n -= (size_t)sent;
    }
    return n ? -1 : 0;
}

static int save_body(void *ctx, const uint8_t *data, size_t n)
{
    struct imds_body *body = ctx;
    if (n > body->cap - body->len) {
        errno = EFBIG;
        return -1;
    }
    memcpy(body->buf + body->len, data, n);
    body->len += n;
    return 0;
}

static ssize_t read_response(const struct imds_socket *socket, struct imds_body *body)
{
    struct http1 response;
    http1_init(&response, NULL, save_body, body);
    size_t budget = HTTP1_HEADERS_MAX + 8 * body->cap;
    while (!wait_socket(socket, POLLIN)) {
        uint8_t input[1024];
        ssize_t n = recv(socket->fd, input, sizeof input, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n < 0 || (size_t)n > budget)
            break;
        budget -= (size_t)n;
        errno = 0;
        size_t used;
        int status = http1_feed(&response, input, (size_t)n, &used);
        if (status == HTTP1_DONE && used == (size_t)n && response.status == 200)
            return (ssize_t)body->len;
        if (status == HTTP1_ERROR && response.status == 200 && errno == EFBIG) {
            errno = EINVAL;
            return -1;
        }
        if (status != HTTP1_MORE || !n)
            break;
    }
    errno = ENOENT;
    return -1;
}

static ssize_t request(const struct http1_request *req, char *out, size_t cap)
{
    const struct netaddr addr = {.family = AF_INET, .ip = {169, 254, 169, 254}, .port = 80};
    union sockaddr_inet peer;
    socklen_t len = netaddr_sockaddr(&addr, &peer);
    struct imds_socket socket = {.deadline = loop_now() + IMDS_TIMEOUT_MS,
                                 .fd = sock_tcp_connect(&peer.sa, len)};
    if (socket.fd < 0) {
        errno = ENOENT;
        return -1;
    }
    ssize_t result = -1;
    if (!wait_socket(&socket, POLLOUT) && !sock_connect_result(socket.fd) &&
        !http1_write_head(req, send_head, &socket)) {
        struct imds_body body = {.buf = out, .cap = cap};
        result = read_response(&socket, &body);
    } else
        errno = ENOENT;
    int error = errno;
    close(socket.fd);
    errno = error;
    return result;
}

ssize_t ipn_config_imds_read(char *out, size_t cap)
{
    struct http1_header headers[] = {{"Connection", "close"},
                                     {"X-aws-ec2-metadata-token-ttl-seconds", "300"}};
    struct http1_request req = {.method = "PUT",
                                .target = "/latest/api/token",
                                .host = "169.254.169.254",
                                .headers = headers,
                                .count = sizeof headers / sizeof headers[0],
                                .length = 0};
    char token[IMDS_TOKEN_MAX + 1];
    const char *trimmed = token;
    ssize_t n = request(&req, token, IMDS_TOKEN_MAX);
    size_t len = ascii_trim_space(&trimmed, n < 0 ? 0 : (size_t)n);
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)trimmed[i] <= ' ' || (unsigned char)trimmed[i] >= 127) {
            errno = ENOENT;
            return -1;
        }
    token[(size_t)(trimmed - token) + len] = 0;
    headers[1] = (struct http1_header){"X-aws-ec2-metadata-token", trimmed};
    req.method = "GET";
    req.target = "/latest/user-data";
    req.length = HTTP1_NO_LENGTH;
    return request(&req, out, cap);
}

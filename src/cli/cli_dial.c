/* Upgrade the shared LocalAPI HTTP transport into an owned TCP stream.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_dial.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_poll.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

struct dial_response {
    char address[NETADDR_PORT_TEXT_MAX], error[512];
    size_t len;
    int self;
};
static int dial_header(void *ctx, const char *name, const char *value)
{
    struct dial_response *r = ctx;
    if (!strcmp(name, "dial-addr"))
        fmt_copy(r->address, sizeof r->address, value);
    else if (!strcmp(name, "dial-self"))
        r->self = !strcmp(value, "true");
    return 0;
}
static int dial_body(void *ctx, const uint8_t *data, size_t n)
{
    struct dial_response *r = ctx;
    if (n >= sizeof r->error - r->len)
        return -1;
    memcpy(r->error + r->len, data, n);
    r->len += n;
    return 0;
}
static int dial_direct(const char *address, int *fd)
{
    char host[NETADDR_PORT_TEXT_MAX];
    const char *port = strrchr(address, ':');
    uint64_t number;
    struct netaddr a;
    if (!port || parse_u64(port + 1, strlen(port + 1), 10, &number) || number > 65535)
        return cli_fail("invalid Dial-Addr");
    size_t n = (size_t)(port - address);
    const char *start = address;
    if (*start == '[' && n > 1 && port[-1] == ']') {
        start++;
        n -= 2;
    }
    if (n >= sizeof host)
        return cli_fail("invalid Dial-Addr");
    memcpy(host, start, n);
    host[n] = 0;
    if (netaddr_parse(&a, host))
        return cli_fail("invalid Dial-Addr");
    a.port = (uint16_t)number;
    int error = cli_tcp_connect(&a, -1, fd);
    if (!error)
        return 0;
    if (*fd >= 0)
        close(*fd);
    return cli_fail("dial tcp %s: connect: %s", address, go_errno_text(error));
}

int cli_dial_tcp(const char *host, unsigned port, int *fd)
{
    const char *path = "/localapi/v0/dial";
    if (host[strcspn(host, "\r\n")])
        return cli_fail("invalid header field value for \"Dial-Host\"");
    if (strlen(host) > 255)
        return cli_fail("dial host too long");
    char number[8];
    fmt(number, sizeof number, "%u", port);
    const struct http1_header headers[] = {{"Connection", "upgrade"},
                                           {"Upgrade", "ts-dial"},
                                           {"Dial-Network", "tcp"},
                                           {"Dial-Host", host},
                                           {"Dial-Port", number}};
    const struct lc_request q = {.method = "POST", .path = path, .headers = headers, .count = 5};
    *fd = lc_dial(path);
    if (*fd < 0)
        return 1;
    if (lc_write_head(*fd, &q)) {
        close(*fd);
        return cli_fail("dial request: %s", go_errno_text(errno));
    }
    struct dial_response r = {0};
    struct http1 parser;
    http1_init(&parser, dial_header, dial_body, &r);
    int rc = HTTP1_MORE;
    while (rc == HTTP1_MORE) {
        uint8_t byte;
        ssize_t n = read(*fd, &byte, 1);
        if (n < 0 && errno == EINTR)
            continue;
        size_t used;
        rc = http1_feed(&parser, &byte, n > 0 ? 1 : 0, &used);
        if (n <= 0 && rc == HTTP1_MORE)
            rc = HTTP1_ERROR;
    }
    if (rc == HTTP1_UPGRADE && parser.status == 101)
        return 0;
    close(*fd);
    if (rc == HTTP1_DONE && parser.status == 200 && r.self)
        return *r.address ? dial_direct(r.address, fd)
                          : cli_fail("server returned Dial-Self without Dial-Addr");
    return cli_fail("unexpected HTTP response: %u %s, %s", parser.status,
                    http1_reason(parser.status), r.error);
}

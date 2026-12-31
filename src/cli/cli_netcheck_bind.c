/* netcheck's bind address and its UDP sockets, as cmd/tailscale/cli/netcheck.go and
 * net/netcheck bind them. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_netcheck_bind.h"
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/resolve.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_out.h"
#include "magic/netcheck.h"
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct bind_request {
    struct netaddr addr;
    struct resolve_result resolved;
    char host[256];
    const char *env; /* TS_DEBUG_NETCHECK_UDP_BIND, when it set the address */
    const char *error;
    const char *zone;
    unsigned scope;
    int lookup_done;
};

static const char *environment_bind(struct bind_request *bind, const char *text)
{
    const char *colon = strrchr(text, ':');
    if (!colon)
        return "missing port in address";
    size_t n = (size_t)(colon - text);
    if (*text == '[') {
        const char *end = strchr(text, ']');
        if (!end)
            return "missing ']' in address";
        if (end + 1 != colon)
            return end[1] == ':' ? "too many colons in address" : "missing port in address";
        text++;
        n -= 2;
    } else if (memchr(text, ':', n))
        return "too many colons in address";
    if (memchr(text, '[', n) || strchr(colon + 1, '['))
        return "unexpected '[' in address";
    if (memchr(text, ']', n) || strchr(colon + 1, ']'))
        return "unexpected ']' in address";
    if (n >= sizeof bind->host)
        return "no suitable address found";
    memcpy(bind->host, text, n);
    bind->host[n] = 0;
    uint64_t port = 0;
    const char *service = colon + 1, *digits = service;
    if (*digits == '+')
        digits++;
    if (*service && parse_u64(digits, strlen(digits), 10, &port)) {
        struct servent *entry = getservbyname(service, "udp");
        if (!entry)
            return "unknown port";
        port = ntohs((uint16_t)entry->s_port);
    }
    if (port > UINT16_MAX)
        return "invalid port";
    if (n)
        (void)netaddr_parse_zone(&bind->addr, bind->host, &bind->zone);
    bind->addr.port = (uint16_t)port;
    return NULL;
}
/* The local address the checks bind: --bind-address, --bind-port or
 * TS_DEBUG_NETCHECK_UDP_BIND. Returns 0 or cli_fail's 1. */
static int read_bind(struct bind_request *bind)
{
    int64_t port = cli_flag_int("bind-port", 0);
    if (port < 0 || port > 65535)
        return cli_fail("invalid bind port number: %lld", (long long)port);
    if (cli_flag_given("bind-address")) {
        const char *value = cli_flag_str("bind-address", "");
        if (netaddr_parse_zone(&bind->addr, value, &bind->zone)) {
            char quote[512];
            flag_quote(quote, sizeof quote, value);
            return cli_fail("invalid bind address: %s", quote);
        }
        netaddr_format(&bind->addr, bind->host, sizeof bind->host);
    } else if (!cli_flag_given("bind-port")) {
        const char *env = getenv("TS_DEBUG_NETCHECK_UDP_BIND");
        if (env && *env) {
            bind->env = env;
            bind->error = environment_bind(bind, env);
            return 0;
        }
    }
    bind->addr.port = (uint16_t)port;
    return 0;
}

static void bind_resolved(void *ctx, int error, const struct resolve_result *result)
{
    struct bind_request *bind = ctx;
    if (!error)
        bind->resolved = *result;
    else
        bind->error = "no such host";
    bind->lookup_done = 1;
    loop_stop();
}

static int bind_family(struct bind_request *request, enum netaddr_slot slot, char *error,
                       size_t cap)
{
    unsigned version = slot == NETADDR_V6 ? 6 : 4;
    struct netaddr addr = request->addr;
    if (request->error) {
        fmt(error, cap, "listen udp%u: address %s: %s", version, request->env, request->error);
        return -1;
    }
    netaddr_unmap(&addr);
    int family = netaddr_slot_family(slot);
    uint16_t port = addr.port;
    if (request->lookup_done && (version == 6 ? request->resolved.n6 : request->resolved.n4))
        addr = version == 6 ? request->resolved.v6[0] : request->resolved.v4[0];
    else if (request->lookup_done ||
             (addr.family && addr.family != family &&
              !(addr.family == AF_INET6 && netaddr_is_unspecified(&addr)))) {
        fmt(error, cap, "listen udp%u: address %s: no suitable address found", version,
            request->host);
        return -1;
    }
    addr.family = (uint8_t)family;
    addr.port = port;
    if (!magic_check_bind(&addr, request->scope))
        return 0;
    int err = errno;
    char text[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&addr, text, sizeof text);
    fmt(error, cap, "listen udp%u %s: %s: %s", version, text,
        err == EAFNOSUPPORT ? "socket" : "bind", go_errno_text(err));
    return -1;
}

static void open_bind(struct bind_request *request, int verbose)
{
    if (request->zone) {
        uint64_t number;
        request->scope = if_nametoindex(request->zone);
        if (!request->scope && !parse_u64(request->zone, strlen(request->zone), 10, &number) &&
            number <= UINT32_MAX)
            request->scope = (unsigned)number;
    }
    if (!request->error && !request->addr.family && *request->host) {
        if (resolve_start(request->host, bind_resolved, request))
            request->error = "no such host";
        else if (!request->lookup_done && loop_run()) {
            resolve_cancel(request);
            request->error = "no such host";
        }
    }
    char error[NETADDR_SLOTS][512];
    unsigned failed = 0;
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
        if (!bind_family(request, slot, error[slot], sizeof error[slot]))
            continue;
        failed++;
        if (verbose) {
            cli_log_time();
            fd_printf(2, "netcheck: udp%u: %s\n", slot == NETADDR_V6 ? 6u : 4u, error[slot]);
        }
    }
    if (failed == NETADDR_SLOTS)
        fd_printf(2, "netcheck: UDP test failure: %s\n%s\n", error[NETADDR_V4], error[NETADDR_V6]);
}

int cli_netcheck_bind(int verbose)
{
    struct bind_request bind = {0};
    if (read_bind(&bind))
        return 1;
    if (loop_init())
        return cli_fail("netcheck: %s", go_errno_text(errno));
    if (UTS_HAS_NATTRAVERSAL)
        open_bind(&bind, verbose);
    return 0;
}

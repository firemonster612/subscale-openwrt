/* tailscale ip: the Tailscale IPs of this node, a peer or a Service, after
 * cmd/tailscale/cli/ip.go. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>

/* A node's or Service's addresses, in the order LocalAPI lists them. */
struct ip_list {
    const struct netaddr *ips;
    unsigned count;
};

/* --assert: succeed when ip is one of this node's IPs, else fail listing them. */
static int assert_ip(const struct cli_status *st, const char *want)
{
    char list[256], ip[NETADDR_TEXT_MAX];
    size_t n = fmt(list, sizeof list, "[");
    for (unsigned k = 0; k < st->nips; k++) {
        (void)netaddr_format(&st->ips[k], ip, sizeof ip);
        if (!strcmp(ip, want))
            return 0;
        if (n < sizeof list)
            n += fmt(list + n, sizeof list - n, "%s%s", k ? " " : "", ip);
    }
    return cli_fail("assertion failed: IP \"%s\" not found among %s]", want, list);
}
/* serviceAddrsMatchingIP: the addresses of the Service that has ip among them, copied into
 * store; a count of 0 when no Service has it. 0, or cli_fail's 1. */
static int service_ips(const struct netaddr *ip, struct netaddr store[CLI_MAX_IPS],
                       struct ip_list *out)
{
    struct lc_response r;
    if (lc_get("/localapi/v0/services", &r))
        return 1;
    struct cli_json_view services = lc_json(&r), svc, addr;
    size_t cursor = 0;
    *out = (struct ip_list){store, 0};
    while ((svc = cli_json_item(services, &cursor)).json) {
        struct cli_json_view addrs = cli_json_get(svc, "Addrs");
        size_t at = 0;
        unsigned count = 0;
        int match = 0;
        while ((addr = cli_json_item(addrs, &at)).json && count < CLI_MAX_IPS) {
            char text[NETADDR_TEXT_MAX];
            if (json_value_string(addr.json, addr.len, text, sizeof text) ||
                netaddr_parse(&store[count], text))
                continue;
            match |= netaddr_ip_equal(&store[count++], ip);
        }
        if (match) {
            out->count = count;
            return 0;
        }
    }
    return 0;
}
/* The IPs of the node or Service target names, resolved as runIP resolves its argument: to
 * an IP, then to the peer or this node holding it, then to the Service. 0, or cli_fail's 1. */
static int target_ips(const struct cli_status *st, const char *target,
                      struct netaddr store[CLI_MAX_IPS], struct ip_list *out)
{
    char text[NETADDR_TEXT_MAX];
    int self;
    if (cli_target_ip(st, target, text, &self))
        return 1;
    struct netaddr ip;
    if (netaddr_parse(&ip, text))
        return cli_fail("no peer or service found with IP %s", text);
    for (size_t i = 0; i <= st->npeers; i++) {
        const struct cli_peer *p = i < st->npeers ? &st->peers[i] : &st->self;
        for (unsigned k = 0; k < p->nips; k++)
            if (netaddr_ip_equal(&p->ips[k], &ip)) {
                *out = (struct ip_list){p->ips, p->nips};
                return 0;
            }
    }
    if (service_ips(&ip, store, out))
        return 1;
    return out->count ? 0 : cli_fail("no peer or service found with IP %s", text);
}
int cli_ip(int argc, char **argv)
{
    int want1 = cli_flag_bool("1", 0), want4 = cli_flag_bool("4", 0), want6 = cli_flag_bool("6", 0);
    const char *assert = cli_flag_str("assert", "");
    if (argc > 1)
        return cli_fail("too many arguments, expected at most one peer");
    if (want1 + want4 + want6 > 1)
        return cli_fail("tailscale ip -1, -4, and -6 are mutually exclusive");
    int v4 = want4 || !want6, v6 = want6 || !want4;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return 1;
    if (*assert)
        return assert_ip(st, assert);
    struct netaddr store[CLI_MAX_IPS];
    struct ip_list ips = {st->ips, st->nips};
    if (argc && target_ips(st, argv[0], store, &ips))
        return 1;
    if (!ips.count)
        return cli_fail("no current Tailscale IPs; state: %s", st->backend_state);
    int match = 0;
    for (unsigned k = 0; k < (want1 ? 1u : ips.count); k++) {
        int is6 = ips.ips[k].family == AF_INET6;
        if ((is6 && v6) || (!is6 && v4)) {
            char ip[NETADDR_TEXT_MAX];
            match = 1;
            (void)netaddr_format(&ips.ips[k], ip, sizeof ip);
            fd_printf_stdout("%s\n", ip);
        }
    }
    if (!match && want4)
        return cli_fail("no Tailscale IPv4 address");
    if (!match && want6)
        return cli_fail("no Tailscale IPv6 address");
    return 0;
}

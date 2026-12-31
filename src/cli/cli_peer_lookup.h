/* Match LocalAPI status peers by Tailscale IP, FQDN, or first DNS label.
 * Ported from Tailscale cmd/tailscale/cli/ssh.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#ifndef SUBSCALE_CLI_PEER_LOOKUP_H
#define SUBSCALE_CLI_PEER_LOOKUP_H
#include "base/netaddr.h"
#include "cli/cli_json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>
#include <strings.h>

/* nodeDNSNameFromArg in Tailscale's cmd/tailscale/cli/ssh.go. */
static int matches(struct cli_json_view peer, const char *host)
{
    struct netaddr ip;
    if (!*host)
        return 0;
    if (!netaddr_parse(&ip, host)) {
        size_t cursor = 0;
        struct cli_json_view ips = cli_json_get(peer, "TailscaleIPs"), v;
        while ((v = cli_json_item(ips, &cursor)).json) {
            char text[64];
            struct netaddr candidate;
            if (!json_value_string(v.json, v.len, text, sizeof text) &&
                !netaddr_parse(&candidate, text) && netaddr_equal(&ip, &candidate))
                return 1;
        }
        return 0;
    }
    char name[256];
    cli_json_text(peer, "DNSName", name, sizeof name);
    size_t hn = strlen(host), nn = strlen(name);
    hn -= hn && host[hn - 1] == '.';
    nn -= nn && name[nn - 1] == '.';
    return (hn == nn && !strncasecmp(host, name, hn)) ||
        (strlen(host) == strcspn(name, ".") && !strncasecmp(host, name, strlen(host)));
}

/* Iterate matching views in place, so callers can return as soon as one is usable. */
#define CLI_PEER_MATCHES(peer, peers, host) \
    for (size_t peer_cursor = 0; ((peer) = cli_json_item((peers), &peer_cursor)).json;) \
        if (!matches((peer), (host))) \
            continue; \
        else

#endif

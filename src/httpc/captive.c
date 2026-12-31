/* Select and probe endpoints as Tailscale v1.104.7's net/captivedetection does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "httpc/captive.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "httpc/httpc.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static unsigned region_hosts(const struct netmap *m, const struct nm_region *g, const char **hosts,
                             unsigned count)
{
    for (const struct nm_derp_node *n = netmap_first(m, g->nodes); n && count < CAPTIVE_PROBES;
         n = netmap_next(m, n)) {
        if (!n->port80)
            continue;
        const char *host = netmap_string(m, n->ipv4);
        struct netaddr ip;
        if (!netaddr_parse(&ip, host) && ip.family == AF_INET)
            hosts[count++] = host;
    }
    return count;
}

unsigned captive_endpoints(const struct netmap *m, uint16_t preferred, const char **hosts)
{
    const struct nm_region *regions = m ? netmap_regions(m) : NULL;
    if (!regions) {
        /* A sample from v1.104.7's static DNS fallback DERP map. */
        static const char *const fallback[CAPTIVE_PROBES] = {
            "104.248.8.210", "165.22.33.71", "64.225.56.166", "137.220.36.168", "18.230.97.74"};
        memcpy(hosts, fallback, sizeof fallback);
        return CAPTIVE_PROBES;
    }
    unsigned count = 0;
    for (unsigned pass = 0; pass < 2; pass++)
        for (const struct nm_region *g = regions; g && count < CAPTIVE_PROBES;
             g = netmap_next(m, g)) {
            if (!g->avoid && !g->no_measure &&
                (netmap_u16(g->region_id) == preferred) == (pass == 0))
                count = region_hosts(m, g, hosts, count);
        }
    if (count < CAPTIVE_PROBES)
        hosts[count++] = "controlplane.tailscale.com";
    if (count < CAPTIVE_PROBES)
        hosts[count++] = "login.tailscale.com";
    return count;
}

int captive_probe_found(const struct captive_probe *p, unsigned status)
{
    return status && (status != 204 || (*p->challenge && !p->accepted));
}

static int response_header(void *ctx, const char *name, const char *value)
{
    struct captive_probe *p = ctx;
    static const char prefix[] = "response ";
    if (!p->answered && !strcmp(name, "x-tailscale-response")) {
        p->answered = 1;
        p->accepted = !strncmp(value, prefix, sizeof prefix - 1) &&
            !strcmp(value + sizeof prefix - 1, p->challenge);
    }
    return 0;
}

int captive_probe_start(struct captive_probe *p, struct httpc *c, const char *host, uint32_t ms,
                        httpc_done_fn *done, uint8_t *tx)
{
    fmt_copy(p->host, sizeof p->host, host);
    struct netaddr literal;
    int challenge = !netaddr_parse(&literal, host);
    p->challenge[0] = 0;
    if (challenge)
        fmt(p->challenge, sizeof p->challenge, "ts_%s", host);
    p->answered = p->accepted = 0;
    const struct httpc_handler handler = {.header = response_header, .done = done, .ctx = p};
    const struct httpc_request request = {
        .head = http1_captive_request(&p->head, p->host, challenge ? p->challenge : NULL),
        .host = p->host,
        .port = 80,
        .headers_only = 1,
        .skip_long_headers = 1,
        .timeouts.total_ms = ms < CAPTIVE_TIMEOUT_MS ? ms : CAPTIVE_TIMEOUT_MS};
    return httpc_start(c, &request, &handler, NULL, tx, CAPTIVE_TX_SIZE);
}

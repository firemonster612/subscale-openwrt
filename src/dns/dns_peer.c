/* Select the OS stub resolver or configured defaults for PeerAPI DNS queries.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "dns/dns_peer.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_os.h"
#include "dns/dns_resolvconf.h"
#include "metrics/metrics.h"
#include <stdint.h>
#include <string.h>

static int first_nameserver(void *ctx, const char *value,
                            const struct dns_resolvconf_server *server)
{
    if (!server)
        return 0;
    *(const char **)ctx = value;
    return 1;
}

static int forward(const struct dns_config *config, const uint8_t *q, size_t n,
                   struct dns_fwd_completion completion)
{
    struct dns_forward route = {.resolvers = config->defaults};
    int result = dns_fwd_start(config, &route, q, n, DNS_FWD_TCP, completion);
    if (result)
        metric_inc(DNS_EXIT_FORWARD);
    return result;
}

int dns_peer_start(const struct dns_config *config, const uint8_t *q, size_t n, dns_reply_cb done,
                   void *ctx)
{
    /* When we own OS DNS, resolv.conf points at Quad100. The reference skips
     * that loop and uses defaults, never its local hosts or split DNS zones. */
    const struct dns_fwd_completion completion = {.done = done, .ctx = ctx};
    if (config->accept_dns != DNS_ACCEPT_OFF && config->defaults.off)
        return forward(config, q, n, completion);
    char base[2048];
    if (dns_os_base(base, sizeof base) < 0) {
        metric_inc(DNS_EXIT_RESOLVCONF);
        return -1;
    }
    const char *ip = NULL;
    char *save;
    for (char *line = strtok_r(base, "\n", &save); line && !ip; line = strtok_r(NULL, "\n", &save))
        (void)dns_resolvconf_parse_line(line, first_nameserver, &ip);
    if (!ip) {
        metric_inc(DNS_EXIT_RESOLVCONF);
        return -1;
    }
    uint8_t mem[256];
    struct dns_config c;
    if (dns_config_init(&c, mem, sizeof mem) || dns_config_set_resolver(&c, ip))
        return -1;
    return forward(&c, q, n, completion);
}

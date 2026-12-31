/* Match Tailscale v1.104.7 certificate domain and wildcard capability checks. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme_domain.h"
#include "acme/acme_crypto.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <string.h>

static const struct nm_dns *dns_config(const struct netmap *map)
{
    return map ? netmap_at(map, netmap_state(map)->dns) : NULL;
}
static int cert_domain(const struct netmap *map, const char *domain)
{
    const struct nm_dns *dns = dns_config(map);
    for (const struct nm_text *t = dns ? netmap_first(map, dns->cert_domains) : NULL; t;
         t = netmap_next(map, t))
        if (!strcmp(netmap_string(map, t->value), domain))
            return 1;
    return 0;
}
enum acme_funnel acme_domain_funnel(const struct netmap *map, struct serve_view serve,
                                    const char *domain)
{
    char target[ACME_DOMAIN_MAX + 8];
    if (!*domain || !strncmp(domain, LIT("*.")) ||
        fmt(target, sizeof target, "%s:443", domain) >= sizeof target ||
        !serve_config_funnel(serve, target))
        return ACME_FUNNEL_NONE;
    return cert_domain(map, domain) ? ACME_FUNNEL_CERT_DOMAIN : ACME_FUNNEL_BYO;
}
/* name's len bytes as a JSON string, cut to fit out. */
static void quote(char out[ACME_DOMAIN_MAX * 2], const char *name, size_t len)
{
    struct json_w w;
    json_w_init(&w, out, ACME_DOMAIN_MAX * 2 - 1);
    json_str(&w, name, len);
    out[w.len] = 0;
}
int acme_domain_syntax(const char *name)
{
    const char *base = name + (!strncmp(name, LIT("*.")) ? 2 : 0);
    return strchr(base, '.') && !strstr(name, "..") && !strpbrk(name, ":/\\") && !strchr(base, '*');
}
const char *acme_domain(const struct netmap *map, struct serve_view serve, const char *name,
                        char out[ACME_DOMAIN_MAX], char error[512])
{
    size_t n = strlen(name);
    if (n && name[n - 1] == '.')
        n--;
    if (!n || n >= ACME_DOMAIN_MAX)
        return "invalid domain";
    memcpy(out, name, n);
    out[n] = 0;
    int wildcard = !strncmp(out, LIT("*."));
    const char *base = out + (wildcard ? 2 : 0);
    if (!acme_domain_syntax(out))
        return "invalid domain";
    if (!map)
        return "no netmap available";
    const struct nm_dns *dns = dns_config(map);
    int byo = acme_domain_funnel(map, serve, out) == ACME_FUNNEL_BYO;
    if ((!dns || !dns->cert_domains.first.off) && !byo)
        return "your Tailscale account does not support getting TLS certs";
    if (wildcard) {
        const struct nm_node *self = netmap_self(map);
        if (!netmap_node_has_cap(map, self, "dns-subdomain-resolve"))
            return "wildcard certificates are not enabled for this node";
    }
    if (cert_domain(map, base) || byo)
        return NULL;
    char options[384];
    size_t used = 0;
    for (const struct nm_text *t = dns ? netmap_first(map, dns->cert_domains) : NULL; t;
         t = netmap_next(map, t)) {
        const char *v = netmap_string(map, t->value);
        char quoted[ACME_DOMAIN_MAX * 2];
        quote(quoted, v, strlen(v));
        if (used < sizeof options)
            used += fmt(options + used, sizeof options - used, "%s%s", used ? " " : "", quoted);
    }
    char quoted[ACME_DOMAIN_MAX * 2];
    quote(quoted, out, n);
    if (wildcard)
        fmt(error, 512, "invalid domain %s; wildcard certificates are not enabled for this domain",
            quoted);
    else
        fmt(error, 512, "invalid domain %s; must be one of [%s]", quoted, options);
    return error;
}

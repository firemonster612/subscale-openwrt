/* Decode the self node's app connector policy and select attributes for its tags.
 * Follows Tailscale ipn/ipnlocal/local.go. Copyright Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "ipn/ipn_appc_internal.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include "tailcfg/appc_limits.h"
#include <stdint.h>
#include <string.h>

static int find_name(const struct appc_config *cfg, const struct appc_domain *names, size_t count,
                     const char *name)
{
    for (size_t i = 0; i < count; i++)
        if (!strcmp(ipn_appc_name(cfg, names[i]), name))
            return (int)i;
    return -1;
}

int ipn_appc_domain_find(const struct appc_config *cfg, const char *name)
{
    return find_name(cfg, cfg->domains, cfg->ndomains, name);
}

static int add_name(struct appc_config *cfg, struct appc_domain *names, size_t *count, size_t cap,
                    const char *name)
{
    int i = find_name(cfg, names, *count, name);
    if (i >= 0)
        return i;
    if (*count == cap) {
        static int domains_full, wildcards_full;
        int *logged = cap == APPC_DOMAINS_MAX ? &domains_full : &wildcards_full;
        if (!*logged) {
            log_printf("appc: %s limit reached (%zu)",
                       cap == APPC_DOMAINS_MAX ? "domain" : "wildcard", cap);
            *logged = 1;
        }
        return -1;
    }
    size_t len = strlen(name);
    if (len >= sizeof cfg->names - cfg->names_used) {
        static int logged;
        if (!logged) {
            log_printf("appc: name pool full");
            logged = 1;
        }
        return -1;
    }
    memcpy(cfg->names + cfg->names_used, name, len + 1);
    names[*count] = (struct appc_domain){(uint16_t)cfg->names_used, (uint16_t)len};
    cfg->names_used += len + 1;
    return (int)(*count)++;
}

int ipn_appc_domain_add(struct appc_config *cfg, const char *name)
{
    return add_name(cfg, cfg->domains, &cfg->ndomains, APPC_DOMAINS_MAX, name);
}

int ipn_appc_wildcard_add(struct appc_config *cfg, const char *suffix)
{
    return add_name(cfg, cfg->wildcards, &cfg->nwildcards, APPC_WILDCARDS_MAX, suffix);
}

static int domain_suffix(const char *name, size_t n, const char *suffix, size_t s)
{
    if (n && name[n - 1] == '.')
        n--;
    if (s && suffix[s - 1] == '.')
        s--;
    if (s && *suffix == '.') {
        suffix++;
        s--;
    }
    return s && s < n && name[n - s - 1] == '.' && !memcmp(name + n - s, suffix, s);
}

int ipn_appc_wildcard_matches(const struct appc_config *cfg, const char *name)
{
    size_t len = strlen(name);
    for (size_t i = 0; i < cfg->nwildcards; i++)
        if (domain_suffix(name, len, ipn_appc_name(cfg, cfg->wildcards[i]), cfg->wildcards[i].len))
            return 1;
    return 0;
}

static int matches(const struct netmap *map, const struct nm_node *self, const char *list,
                   size_t len)
{
    size_t cursor = 0, n;
    const char *v;
    while ((v = json_value_item(list, len, &cursor, &n))) {
        char tag[DNSMSG_NAME_MAX + 1];
        if (json_value_string(v, n, tag, sizeof tag))
            continue;
        if (!strcmp(tag, "*"))
            return 1;
        for (const struct nm_text *t = netmap_first(map, self->tags); t; t = netmap_next(map, t))
            if (!strcmp(netmap_string(map, t->value), tag))
                return 1;
    }
    return 0;
}

static int add_domains(struct appc_config *cfg, const char *attr, size_t len)
{
    size_t count, cursor = 0, n;
    const char *list = json_value_member(attr, len, "domains", &count), *v;
    while (list && (v = json_value_item(list, count, &cursor, &n))) {
        char name[DNSMSG_NAME_MAX + 1];
        if (json_value_string(v, n, name, sizeof name) || !*name)
            continue;
        int i = !strncmp(name, LIT("*.")) ? ipn_appc_wildcard_add(cfg, name + 2)
                                          : ipn_appc_domain_add(cfg, name);
        if (i < 0)
            return -1;
    }
    return 0;
}

static void order_names(struct appc_config *cfg, struct appc_domain *names, size_t count)
{
    /* v1.104.7 sorts policy strings before lowercasing the wildcard suffixes. */
    for (size_t i = 1; i < count; i++) {
        struct appc_domain domain = names[i];
        size_t j = i;
        while (j && strcmp(ipn_appc_name(cfg, names[j - 1]), ipn_appc_name(cfg, domain)) > 0) {
            names[j] = names[j - 1];
            j--;
        }
        names[j] = domain;
    }
    for (size_t i = 0; i < count; i++)
        ascii_lower_in_place(cfg->names + names[i].offset);
}

static int add_routes(struct appc_config *cfg, const char *attr, size_t len)
{
    size_t count, cursor = 0, n;
    const char *list = json_value_member(attr, len, "routes", &count), *v;
    while (list && (v = json_value_item(list, count, &cursor, &n))) {
        struct netprefix p;
        char text[NETADDR_PREFIX_TEXT_MAX];
        if (json_value_string(v, n, text, sizeof text) || prefix_parse(&p, text))
            return -1;
        size_t i = 0;
        for (; i < cfg->nroutes; i++) {
            const struct netprefix *other = &cfg->routes[i];
            if (prefix_equal(other, &p))
                break;
            if (other->family > p.family ||
                (other->family == p.family && memcmp(other->ip, p.ip, sizeof p.ip) > 0))
                break;
        }
        if (i < cfg->nroutes && prefix_equal(&cfg->routes[i], &p))
            continue;
        if (cfg->nroutes == APPC_CONTROL_MAX) {
            static int logged;
            if (!logged) {
                log_printf("appc: policy route limit reached (%d)", APPC_CONTROL_MAX);
                logged = 1;
            }
            return -1;
        }
        memmove(cfg->routes + i + 1, cfg->routes + i, (cfg->nroutes - i) * sizeof p);
        cfg->routes[i] = p;
        cfg->nroutes++;
    }
    return 0;
}

int ipn_appc_config_parse(struct appc_config *cfg, const struct netmap *map)
{
    cfg->ndomains = cfg->nwildcards = cfg->nroutes = 0;
    cfg->names_used = 0;
    const struct nm_node *self = netmap_self(map);
    size_t len, cursor = 0, n;
    const char *attrs = netmap_node_cap(map, self, "tailscale.com/app-connectors", &len), *attr;
    while (attrs && (attr = json_value_item(attrs, len, &cursor, &n))) {
        size_t ntags;
        const char *tags = json_value_member(attr, n, "connectors", &ntags);
        if (!tags || !matches(map, self, tags, ntags))
            continue;
        if (add_domains(cfg, attr, n) || add_routes(cfg, attr, n))
            return -1;
    }
    order_names(cfg, cfg->wildcards, cfg->nwildcards);
    order_names(cfg, cfg->domains, cfg->ndomains);
    size_t count = cfg->ndomains;
    cfg->ndomains = 0;
    for (size_t i = 0; i < count; i++)
        if (ipn_appc_domain_find(cfg, ipn_appc_name(cfg, cfg->domains[i])) < 0)
            cfg->domains[cfg->ndomains++] = cfg->domains[i];
    return 0;
}

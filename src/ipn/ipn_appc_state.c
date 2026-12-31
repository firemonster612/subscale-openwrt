/* Marry the connector's bounded tables to Tailscale's profile-scoped RouteInfo JSON.
 * Copyright Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_appc_internal.h"
#include "ipn/ipn_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tailcfg/appc_limits.h"
#include <stdint.h>
#include <string.h>

#define ROUTE_INFO_SUFFIX "||_routeInfo"

_Static_assert(APPC_LEARNED_MAX <= UINT16_MAX, "one-based learned address indices fit");

static void state_key(char out[IPN_PROFILE_KEY_MAX + sizeof ROUTE_INFO_SUFFIX], const char *key)
{
    fmt(out, IPN_PROFILE_KEY_MAX + sizeof ROUTE_INFO_SUFFIX, "%s" ROUTE_INFO_SUFFIX, key);
}

static const char *saved(const char *profile, size_t *len)
{
    char key[IPN_PROFILE_KEY_MAX + sizeof ROUTE_INFO_SUFFIX];
    if (!*profile)
        return NULL;
    state_key(key, profile);
    return ipn_store_get(key, len);
}

static int read_control(struct appc_config *cfg, const char *list, size_t len)
{
    size_t cursor = 0, n;
    const char *v;
    while ((v = json_value_item(list, len, &cursor, &n))) {
        if (cfg->nroutes == APPC_CONTROL_MAX)
            return -1;
        char text[NETADDR_PREFIX_TEXT_MAX];
        if (!json_value_string(v, n, text, sizeof text) &&
            !prefix_parse(&cfg->routes[cfg->nroutes], text))
            cfg->nroutes++;
    }
    return 0;
}

static int read_wildcards(struct appc_config *cfg, const char *list, size_t len)
{
    size_t cursor = 0, n;
    const char *v;
    while ((v = json_value_item(list, len, &cursor, &n))) {
        char name[DNSMSG_NAME_MAX + 1];
        if (!json_value_string(v, n, name, sizeof name) && ipn_appc_wildcard_add(cfg, name) < 0)
            return -1;
    }
    return 0;
}

static int read_domains(struct appc_routes *routes, const char *obj, size_t len)
{
    size_t cursor = 0, n;
    char name[DNSMSG_NAME_MAX + 1];
    const char *values;
    while ((values = json_value_next(obj, len, &cursor, name, sizeof name, &n))) {
        int domain = ipn_appc_domain_add(&routes->config, name);
        if (domain < 0)
            return -1;
        size_t item = 0, alen;
        const char *v;
        while ((v = json_value_item(values, n, &item, &alen))) {
            char text[NETADDR_TEXT_MAX];
            struct netaddr ip;
            if (json_value_string(v, alen, text, sizeof text) || netaddr_parse(&ip, text))
                continue;
            struct netprefix host = prefix_host(&ip);
            if (ipn_appc_address_add(routes, (uint16_t)domain, &host) < 0)
                return -1;
        }
    }
    return 0;
}

static int snapshot_too_large(void)
{
    static int logged;
    if (!logged) {
        log_printf("appc: stored route info exceeds connector limits");
        logged = 1;
    }
    return -1;
}

int ipn_appc_restore(struct appc_routes *routes, const char *profile)
{
    size_t len, n;
    const char *obj = saved(profile, &len);
    if (!obj)
        return 0;
    if (len > APPC_STORE_MAX)
        return snapshot_too_large();
    if (!json_value_object_or_null(obj, len))
        return 0;
    const char *v = json_value_member(obj, len, "Control", &n);
    if (v && read_control(&routes->config, v, n))
        return snapshot_too_large();
    v = json_value_member(obj, len, "Wildcards", &n);
    if (v && read_wildcards(&routes->config, v, n))
        return -1;
    v = json_value_member(obj, len, "Domains", &n);
    return v ? read_domains(routes, v, n) : 0;
}

static void write_domain(struct json_w *w, const struct appc_routes *routes, size_t i,
                         uint16_t first, const uint16_t *next)
{
    json_key(w, ipn_appc_name(&routes->config, routes->config.domains[i]));
    int found = 0;
    for (uint16_t j = first; j; j = next[j - 1]) {
        struct netaddr ip = prefix_addr(&routes->learned[j - 1].host);
        char text[NETADDR_TEXT_MAX];
        if (netaddr_format(&ip, text, sizeof text))
            continue;
        if (!found++)
            json_arr(w);
        json_str(w, text, strlen(text));
    }
    if (found)
        json_arr_end(w);
    else
        json_null(w);
}

static const char *domain_name(const struct appc_config *cfg, uint16_t domain)
{
    return ipn_appc_name(cfg, cfg->domains[domain]);
}

static void domain_sift(const struct appc_config *cfg, uint16_t *order, size_t count, size_t root)
{
    uint16_t domain = order[root];
    const char *name = domain_name(cfg, domain);
    while (root * 2 + 1 < count) {
        size_t child = root * 2 + 1;
        if (child + 1 < count &&
            strcmp(domain_name(cfg, order[child]), domain_name(cfg, order[child + 1])) < 0)
            child++;
        if (strcmp(name, domain_name(cfg, order[child])) >= 0)
            break;
        order[root] = order[child];
        root = child;
    }
    order[root] = domain;
}

static void domain_order(const struct appc_config *cfg, uint16_t *order)
{
    size_t count = cfg->ndomains;
    for (size_t i = 0; i < count; i++)
        order[i] = (uint16_t)i;
    for (size_t i = count / 2; i > 0; i--)
        domain_sift(cfg, order, count, i - 1);
    for (size_t i = count; i > 1; i--) {
        uint16_t last = order[i - 1];
        order[i - 1] = order[0];
        order[0] = last;
        domain_sift(cfg, order, i - 1, 0);
    }
}

static void write_domains(struct json_w *w, const struct appc_routes *routes)
{
    static uint16_t order[APPC_DOMAINS_MAX];
    static uint16_t first[APPC_DOMAINS_MAX], next[APPC_LEARNED_MAX];
    size_t count = routes->config.ndomains;
    domain_order(&routes->config, order);
    memset(first, 0, count * sizeof *first);
    for (size_t j = routes->nlearned; j > 0; j--) {
        uint16_t domain = routes->learned[j - 1].domain;
        next[j - 1] = first[domain];
        first[domain] = (uint16_t)j;
    }
    json_obj(w);
    for (size_t i = 0; i < count; i++)
        write_domain(w, routes, order[i], first[order[i]], next);
    json_obj_end(w);
}

static void write_control(struct json_w *w, const struct appc_config *cfg)
{
    if (!cfg->nroutes)
        return;
    json_key(w, "Control");
    json_arr(w);
    for (size_t i = 0; i < cfg->nroutes; i++) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        if (!prefix_format(&cfg->routes[i], text, sizeof text))
            json_str(w, text, strlen(text));
    }
    json_arr_end(w);
}

static void write_wildcards(struct json_w *w, const struct appc_config *cfg)
{
    if (!cfg->nwildcards)
        return;
    json_key(w, "Wildcards");
    json_arr(w);
    for (size_t i = 0; i < cfg->nwildcards; i++) {
        struct appc_domain suffix = cfg->wildcards[i];
        json_str(w, ipn_appc_name(cfg, suffix), suffix.len);
    }
    json_arr_end(w);
}

static void write_route_info(struct json_w *w, const void *ctx)
{
    const struct appc_routes *routes = ctx;
    json_obj(w);
    write_control(w, &routes->config);
    if (routes->config.ndomains) {
        json_key(w, "Domains");
        write_domains(w, routes);
    }
    write_wildcards(w, &routes->config);
    json_obj_end(w);
}

int ipn_appc_store(const struct appc_routes *routes, const char *profile,
                   const struct ipn_prefs *prefs)
{
    if (!*profile)
        return 0;
    char key[IPN_PROFILE_KEY_MAX + sizeof ROUTE_INFO_SUFFIX];
    state_key(key, profile);
    struct ipn_store_write writes[2] = {{.key = key}};
    if (prefs) {
        writes[1].key = profile;
        writes[1].value = ipn_encode_prefs(profile, prefs, &writes[1].len);
        if (!writes[1].value)
            return -1;
    }
    return ipn_store_put_json(writes, prefs ? 2 : 1, write_route_info, routes);
}

enum route_info_list {
    ROUTE_INFO_PREFIX,
    ROUTE_INFO_ADDRESS,
    ROUTE_INFO_WILDCARD
};

static int canonical_list(struct json_w *w, const char *list, size_t len, enum route_info_list type)
{
    if (json_value_is_null(list, len)) {
        json_null(w);
        return 0;
    }
    if (*list != '[')
        return -1;
    json_arr(w);
    size_t cursor = 0, n;
    const char *v;
    while ((v = json_value_item(list, len, &cursor, &n))) {
        char text[DNSMSG_NAME_MAX + 1];
        if (json_value_string(v, n, text, sizeof text))
            return -1;
        if (type == ROUTE_INFO_PREFIX) {
            struct netprefix p;
            if (prefix_parse(&p, text) || prefix_format(&p, text, sizeof text))
                return -1;
        } else if (type == ROUTE_INFO_ADDRESS) {
            struct netaddr ip;
            if (netaddr_parse(&ip, text) || netaddr_format(&ip, text, sizeof text))
                return -1;
        }
        json_str(w, text, strlen(text));
    }
    json_arr_end(w);
    return 0;
}

static int canonical_domains(struct json_w *w, const char *obj, size_t len)
{
    json_obj(w);
    char key[DNSMSG_NAME_MAX + 1];
    const char *after = NULL, *values;
    size_t n;
    while ((values = json_value_next_key(obj, len, after, key, sizeof key, &n))) {
        json_key(w, key);
        if (canonical_list(w, values, n, ROUTE_INFO_ADDRESS))
            return -1;
        after = key;
    }
    json_obj_end(w);
    return 0;
}

static int canonical_field(struct json_w *w, const char *stored, size_t len, const char *key,
                           enum route_info_list type)
{
    size_t n, cursor = 0, first;
    const char *list = json_value_member(stored, len, key, &n);
    if (!list || json_value_is_null(list, n))
        return 0;
    if (*list != '[')
        return -1;
    if (!json_value_item(list, n, &cursor, &first))
        return 0;
    json_key(w, key);
    return canonical_list(w, list, n, type);
}

const char *ipn_appc_route_info(struct json_w *w)
{
    static const char error[] = "invalid app connector route info";
    size_t n;
    const char *stored = saved(ipn_b.profile_key, &n);
    if (stored && n > APPC_STORE_MAX) {
        (void)snapshot_too_large();
        return "app connector route info too large";
    }
    if (stored && !json_value_object_or_null(stored, n))
        return error;
    json_obj(w);
    if (stored) {
        if (canonical_field(w, stored, n, "Control", ROUTE_INFO_PREFIX))
            return error;
        size_t len, cursor = 0, first;
        const char *domains = json_value_member(stored, n, "Domains", &len);
        if (domains && !json_value_is_null(domains, len)) {
            if (*domains != '{')
                return error;
            if (json_value_item(domains, len, &cursor, &first)) {
                json_key(w, "Domains");
                if (canonical_domains(w, domains, len))
                    return error;
            }
        }
        if (canonical_field(w, stored, n, "Wildcards", ROUTE_INFO_WILDCARD))
            return error;
    }
    json_obj_end(w);
    return NULL;
}

void ipn_appc_domain_routes(struct json_w *w)
{
    const struct appc_routes *routes = ipn_appc_active_routes();
    json_obj(w);
    json_key(w, "Domains");
    if (routes)
        write_domains(w, routes);
    else
        json_null(w);
    json_obj_end(w);
}

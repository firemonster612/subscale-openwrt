/* Apply conn25 node capabilities and match connector DNS policy.
 * Behavior follows feature/conn25/conn25.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "netmap/netmap_traffic.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

static struct conn25_config conn25_configs[2];
static struct conn25_config *conn25_current;
static int conn25_enabled;
static const struct netmap *conn25_map;
static int conn25_advertising;

static const char conn25_apps_cap[] = "tailscale.com/app-connectors-experimental";

static int string_value(const char *value, size_t len, char *out, size_t cap)
{
    out[0] = 0;
    if (!value || json_value_is_null(value, len))
        return 0;
    size_t n;
    return json_value_string_n(value, len, out, cap, &n) || strlen(out) != n ? -1 : 0;
}

static int domain_parse(char *text, size_t cap, const char *value, size_t len)
{
    if (string_value(value, len, text, cap))
        return -1;
    char *name = text[0] == '*' && text[1] == '.' ? text + 2 : text;
    if (*name == '.' && name[1])
        memmove(name, name + 1, strlen(name));
    size_t n = strlen(name), label = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c <= ' ' || c == 127 || (c == '.' && !label && n != 1))
            return -1;
        label = c == '.' ? 0 : label + 1;
        if (label > 63)
            return -1;
    }
    if (!n || name[n - 1] != '.')
        name[n++] = '.';
    if (n > DNSMSG_NAME_MAX + 1)
        return -1;
    name[n] = 0;
    ascii_lower_in_place(name);
    return 0;
}

static const char *domain_suffix(const char *domain)
{
    return strncmp(domain, LIT("*.")) == 0 ? domain + 2 : domain;
}

static int domain_add(struct conn25_config *cfg, const char *value, size_t len)
{
    char text[DNSMSG_NAME_MAX + 5];
    if (domain_parse(text, sizeof text, value, len))
        return -1;
    size_t n = strlen(text) + 1;
    if (n > sizeof cfg->domains - cfg->domains_used)
        return -1;
    memcpy(cfg->domains + cfg->domains_used, text, n);
    cfg->domains_used += n;
    return 0;
}

static int has_tag(const struct netmap *map, const struct nm_node *node, const char *tag)
{
    for (const struct nm_text *t = netmap_first(map, node->tags); t; t = netmap_next(map, t))
        if (!strcmp(tag, netmap_string(map, t->value)))
            return 1;
    return 0;
}

static int app_parse(struct conn25_config *cfg, const struct netmap *map,
                     const struct nm_node *self, const char *value, size_t len)
{
    if (cfg->app_count == CONN25_APP_MAX || (*value != '{' && !json_value_is_null(value, len)))
        return -1;
    struct conn25_app *app = &cfg->apps[cfg->app_count];
    *app = (struct conn25_app){.domains = (uint16_t)cfg->domains_used};
    size_t size = 0, cursor = 0, n;
    const char *field = json_value_member(value, len, "name", &size);
    if (string_value(field, size, app->name, sizeof app->name))
        return -1;
    field = json_value_member(value, len, "domains", &size);
    if (field && *field != '[' && !json_value_is_null(field, size))
        return -1;
    const char *item;
    while (field && (item = json_value_item(field, size, &cursor, &n)))
        if (domain_add(cfg, item, n))
            return -1;
    app->domains_end = (uint16_t)cfg->domains_used;
    field = json_value_member(value, len, "connectors", &size);
    if (field && *field != '[' && !json_value_is_null(field, size))
        return -1;
    app->tags = (uint16_t)cfg->tags_used;
    cursor = 0;
    while (field && (item = json_value_item(field, size, &cursor, &n))) {
        char tag[DNSMSG_NAME_MAX + 1];
        if (string_value(item, n, tag, sizeof tag))
            return -1;
        size_t bytes = strlen(tag) + 1;
        if (bytes > sizeof cfg->tags - cfg->tags_used)
            return -1;
        memcpy(cfg->tags + cfg->tags_used, tag, bytes);
        cfg->tags_used += bytes;
        app->self_connector |= has_tag(map, self, tag);
    }
    app->tags_end = (uint16_t)cfg->tags_used;
    cfg->app_count++;
    return 0;
}

static int config_apply(const struct netmap *map)
{
    static const char *const keys[CONN25_POOL_COUNT] = {"v4MagicIPPool", "v6MagicIPPool",
                                                        "v4TransitIPPool", "v6TransitIPPool"};
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    size_t size = 0, cursor = 0, n;
    const char *apps = self ? netmap_node_cap(map, self, conn25_apps_cap, &size) : NULL;
    if (apps && *apps != '[' && !json_value_is_null(apps, size))
        return -1;
    const char *app = apps ? json_value_item(apps, size, &cursor, &n) : NULL;
    if (!app) {
        if (conn25_current) {
            conn25_current->app_count = 0;
            conn25_enabled = 0;
        }
        return 0;
    }
    struct conn25_config *cfg =
        conn25_current == &conn25_configs[0] ? &conn25_configs[1] : &conn25_configs[0];
    cfg->app_count = cfg->domains_used = cfg->tags_used = 0;
    do {
        if (app_parse(cfg, map, self, app, n))
            return -1;
    } while ((app = json_value_item(apps, size, &cursor, &n)));
    cursor = 0;
    const char *list =
        netmap_node_cap(map, self, "tailscale.com/app-connectors-experimental-ippools", &size);
    if (!list || *list != '[')
        return -1;
    const char *pools = json_value_item(list, size, &cursor, &n);
    size_t extra;
    if (!pools || (*pools != '{' && !json_value_is_null(pools, n)) ||
        json_value_item(list, size, &cursor, &extra))
        return -1;
    for (unsigned i = 0; i < CONN25_POOL_COUNT; i++) {
        size_t m = 0;
        const char *pool = json_value_member(pools, n, keys[i], &m);
        if (conn25_pool_parse(&cfg->pools[i], pool, m))
            return -1;
    }
    conn25_client_reconfig(conn25_current, cfg);
    conn25_current = cfg;
    conn25_enabled = 1;
    return 0;
}

void conn25_reconfig(const struct netmap *map)
{
    if (config_apply(map))
        log_printf("conn25: invalid or oversized node capabilities");
    if (conn25_current)
        conn25_map = map;
}

void conn25_reset(void)
{
    if (!conn25_current)
        return;
    conn25_current->app_count = 0;
    conn25_enabled = 0;
    conn25_map = NULL;
    conn25_send_reset();
    conn25_flows_reset();
    conn25_client_reset();
    conn25_mappings_reset();
}

const struct conn25_config *conn25_config(void)
{
    return conn25_current;
}

int conn25_configured(void)
{
    return conn25_enabled;
}

const struct conn25_app *conn25_find_app(const char *name)
{
    const struct conn25_config *cfg = conn25_config();
    if (!cfg)
        return NULL;
    for (size_t i = cfg->app_count; i; i--)
        if (!strcmp(cfg->apps[i - 1].name, name))
            return &cfg->apps[i - 1];
    return NULL;
}

int conn25_granted(const struct netmap *map, const struct nm_node *peer,
                   const struct netaddr *source, const char *app)
{
    char cap[sizeof "tailscale.com/cap/conn25/" + CONN25_APP_NAME - 1];
    fmt(cap, sizeof cap, "tailscale.com/cap/conn25/%s", app);
    return peer && netmap_grants_has(map, peer, source, cap);
}

const struct conn25_app *conn25_dns_app(const struct netmap *map, const struct netaddr *remote,
                                        const char *query)
{
    char name[CONN25_APP_NAME];
    int found = 0;
    for (const char *p = query; *p;) {
        size_t n = strcspn(p, "&");
        int rc = url_form_value(p, n, "app", name, sizeof name);
        if (rc < 0 || (rc && found))
            return NULL;
        found |= rc;
        p += n + (p[n] != 0);
    }
    const struct conn25_app *app = found ? conn25_find_app(name) : NULL;
    if (!app || !app->self_connector)
        return NULL;
    return conn25_granted(map, netmap_source_node(map, remote), remote, name) ? app : NULL;
}

static int domain_contains(const char *domain, const char *name, size_t d, size_t n)
{
    return (d == 1 && *domain == '.') ||
        (n >= d && !strcmp(name + n - d, domain) && (d == n || name[n - d - 1] == '.'));
}

int conn25_dns_name_allowed(const struct conn25_app *app, const char *name)
{
    const char *domains = conn25_config()->domains;
    size_t n = strlen(name);
    for (size_t i = app->domains; i < app->domains_end; i += strlen(domains + i) + 1) {
        const char *domain = domain_suffix(domains + i);
        if (domain_contains(domain, name, strlen(domain), n))
            return 1;
    }
    return 0;
}

void conn25_advertise(int advertise)
{
    if (conn25_advertising != advertise)
        conn25_advertising = advertise;
}

/* Split DNS precedes pool validation in the reference and routes exact names as suffixes. */
int conn25_dns_routes(const struct netmap *map, conn25_dns_route_fn *add, void *ctx)
{
    if (conn25_advertising)
        return 0;
    size_t n, pos = 0, len;
    const char *list = netmap_node_cap(map, netmap_self(map), conn25_apps_cap, &n);
    const char *item;
    while (list && (item = json_value_item(list, n, &pos, &len))) {
        size_t bytes = 0, at = 0, dn;
        char app[CONN25_APP_NAME];
        const char *value = json_value_member(item, len, "name", &bytes);
        if (string_value(value, bytes, app, sizeof app))
            continue;
        const char *domains = json_value_member(item, len, "domains", &bytes);
        while (domains && (value = json_value_item(domains, bytes, &at, &dn))) {
            char text[DNSMSG_NAME_MAX + 5];
            if (!domain_parse(text, sizeof text, value, dn) && add(ctx, domain_suffix(text), app))
                return -1;
        }
    }
    return 0;
}

const char *conn25_client_app(const char *name)
{
    const struct conn25_config *cfg = conn25_config();
    const struct conn25_app *best = NULL;
    size_t specificity = 0, n = strlen(name);
    int self = 0;
    for (size_t a = 0; a < cfg->app_count; a++) {
        const struct conn25_app *app = &cfg->apps[a];
        for (size_t i = app->domains; i < app->domains_end;) {
            const char *text = cfg->domains + i, *domain = domain_suffix(text);
            i += strlen(text) + 1;
            size_t d = strlen(domain);
            size_t match = 0;
            if (text == domain) {
                if (!strcmp(name, domain))
                    match = n + 1;
            } else if (domain_contains(domain, name, d, n))
                match = d;
            if (!match || match < specificity)
                continue;
            if (match > specificity) {
                best = app;
                specificity = match;
                self = 0;
            }
            self |= app->self_connector;
        }
    }
    return best && !(self && conn25_advertising) ? best->name : NULL;
}

static int eligible(const struct netmap *map, const struct nm_node *peer,
                    const struct conn25_config *cfg, const struct conn25_app *app)
{
    if (!netmap_peer_online(peer))
        return 0;
    size_t n = 0;
    const char *host = netmap_metadata(map, peer, NM_META_HOSTINFO, &n);
    const char *v = host ? json_value_member(host, n, "AppConnector", &n) : NULL;
    if (!v || n != sizeof "true" - 1 || memcmp(v, LIT("true")) != 0)
        return 0;
    for (size_t i = app->tags; i < app->tags_end; i += strlen(cfg->tags + i) + 1)
        if (has_tag(map, peer, cfg->tags + i))
            return 1;
    return 0;
}

int conn25_select_connector(const char *name, struct netaddr *addr, struct node_public *key)
{
    const struct conn25_app *app = conn25_find_app(name);
    const struct netmap *map = conn25_map;
    const struct nm_node *self = map ? netmap_self(map) : NULL, *best = NULL;
#if defined(__mips__)
    /* GCC 13 LTO can miss the address store when a connector wins. */
    *addr = (struct netaddr){0};
#endif
    if (!app || !self)
        return 0;
    int64_t priority = 0;
    uint64_t rank = 0;
    const struct conn25_config *cfg = conn25_config();
    for (const struct nm_node *p = netmap_first(map, netmap_state(map)->peers); p;
         p = netmap_next(map, p)) {
        struct netaddr candidate;
        if (!eligible(map, p, cfg, app) || !netmap_peerapi(map, p, &candidate))
            continue;
        int64_t score = netmap_traffic_priority(map, p);
        uint64_t hash = netmap_traffic_rank(self->id, p->id);
        if (!best || score > priority ||
            (score == priority && (hash > rank || (hash == rank && p->id > best->id)))) {
            best = p;
            priority = score;
            rank = hash;
            *addr = candidate;
        }
    }
    if (best && key)
        *key = *netmap_node_key(best);
    return best != NULL;
}

int conn25_dns_url(const char *app, char out[CONN25_DNS_URL_MAX])
{
    struct netaddr addr;
    char host[NETADDR_PORT_TEXT_MAX], escaped[3 * CONN25_APP_NAME];
    if (!conn25_select_connector(app, &addr, NULL) || url_escape(escaped, sizeof escaped, app))
        return -1;
    netaddr_format_port(&addr, host, sizeof host);
    return fmt(out, CONN25_DNS_URL_MAX, "http://%s/dns-query?app=%s", host, escaped) <
            CONN25_DNS_URL_MAX
        ? 0
        : -1;
}

/* Compact MagicDNS snapshots derived from the published netmap.
 * Configuration rules ported from Tailscale ipn/ipnlocal and net/dns.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/dnsmsg.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include "dns/dns_os_resolved.h"
#include "netmap/netmap.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* s as a fully qualified name with one trailing dot, or -1 when it is not a valid name.
 * Control names are also written to OS config files, so reject whitespace. */
static int canonical_fqdn(const char *s, char out[256])
{
    if (*s == '.')
        s++;
    size_t n = strlen(s), label = 0;
    if (n && s[n - 1] == '.')
        n--;
    if (n > DNSMSG_NAME_MAX)
        return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (!dns_name_char(ch))
            return -1;
        if (ch == '.') {
            if (!label || label > DNS_LABEL_MAX)
                return -1;
            label = 0;
        } else
            label++;
        out[i] = (char)ch;
    }
    if (n && (!label || label > DNS_LABEL_MAX))
        return -1;
    out[n++] = '.';
    out[n] = 0;
    return 0;
}
/* Append p's address to list. The caller sets what the record answers. */
static struct dns_address *append_address(struct dns_config *c, struct dns_address_ref *list,
                                          const struct netprefix *p)
{
    struct dns_address_ref ref = dns_arena_new(c, address);
    struct dns_address *a = dns_edit(c, ref), *last;
    if (!a)
        return NULL;
    memcpy(a->ip, p->ip, netaddr_ip_len(p->family));
    a->family = p->family;
    while ((last = dns_edit(c, *list)))
        list = &last->next;
    *list = ref;
    return a;
}
/* A new host named name at the head of c's hosts, or NULL when the arena is full. */
static struct dns_host *new_host(struct dns_config *c, const char *name)
{
    struct dns_host_ref ref = dns_arena_new(c, host);
    struct dns_host *h = dns_edit(c, ref);
    if (!h)
        return NULL;
    h->name = dns_arena_text(c, name);
    if (!h->name.off)
        return NULL;
    h->next = c->hosts;
    c->hosts = ref;
    return h;
}
/* An extra record's name may repeat and joins its host; a node always gets a new host. */
static struct dns_host *extra_record_host(struct dns_config *c, const char *name)
{
    for (struct dns_host *h = dns_edit(c, c->hosts); h; h = dns_edit(c, h->next))
        if (h->extra && !strcmp(dns_str(c, h->name), name))
            return h;
    struct dns_host *h = new_host(c, name);
    if (h)
        h->extra = 1;
    return h;
}
/* Which of a node's addresses answer queries, decided by the self node: only IPv6 ones for an
 * IPv6-only self; otherwise IPv4 ones, and IPv6 ones when the node has no IPv4 address or
 * self asked for AAAA records. */
struct node_answers {
    uint8_t v6_only, aaaa;
};
/* UDP fallback delays for a public resolver upgraded to DoH, from forwarder.go. */
enum {
    DOH_HEAD_START_MS = 500, /* dohHeadStart */
    BACKUP_DELAY_MS = 200    /* wellKnownHostBackupDelay, for a second IP of one family */
};
/* Add node n's host to c, and set *added to it; none when n has no valid name. */
static int add_node(struct dns_config *c, const struct netmap *m, const struct nm_node *n,
                    struct node_answers want, struct dns_host_ref *added)
{
    *added = (struct dns_host_ref){0};
    char name[256];
    if (!n || canonical_fqdn(netmap_string(m, n->name), name))
        return 0;
    /* Preserve control's spelling for PTR, while lookup folds node names. */
    struct dns_host *h = new_host(c, name);
    if (!h)
        return -1;
    h->subdomain = !!(n->dns_caps & NETMAP_DNS_SUBDOMAIN);
    int have4 = 0;
    for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p))
        if (p->prefix.family == AF_INET)
            have4 = 1;
    for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p)) {
        struct dns_address *a = append_address(c, &h->addresses, &p->prefix);
        if (!a)
            return -1;
        a->answer = want.v6_only ? p->prefix.family == AF_INET6
                                 : p->prefix.family == AF_INET || !have4 || want.aaaa;
        a->ptr = (uint8_t)prefix_is_single(&p->prefix);
    }
    *added = c->hosts;
    return 0;
}
/* forwarder.go's UDP start delay for r, a public resolver upgraded to DoH at url: the
 * head start, plus the backup delay if an earlier resolver of r's family has that URL. */
static uint16_t udp_fallback_delay(const struct netmap *m, struct nm_resolver_list list,
                                   const struct nm_resolver *r, const char *url)
{
    struct netaddr ip;
    dns_resolver_ip(netmap_string(m, r->addr), &ip);
    for (const struct nm_resolver *p = netmap_first(m, list); p && p != r; p = netmap_next(m, p)) {
        char previous[DNS_DOH_PROFILE_MAX];
        int ignored;
        const char *base = dns_doh(netmap_string(m, p->addr), previous, &ignored);
        struct netaddr prior;
        if (base && !strcmp(url, base) && dns_resolver_ip(netmap_string(m, p->addr), &prior) &&
            prior.family == ip.family)
            return DOH_HEAD_START_MS + BACKUP_DELAY_MS;
    }
    return DOH_HEAD_START_MS;
}
/* Append one DoH resolver per distinct URL that list's public resolvers upgrade to.
 * Returns the new tail, or NULL on overflow. */
static struct dns_resolver_ref *append_doh_upgrades(struct dns_config *c, const struct netmap *m,
                                                    struct nm_resolver_list list,
                                                    struct dns_resolver_ref *tail)
{
    const struct dns_resolver_ref *head = tail;
    for (const struct nm_resolver *r = netmap_first(m, list); r; r = netmap_next(m, r)) {
        char profile[DNS_DOH_PROFILE_MAX];
        int only;
        const char *url = dns_doh(netmap_string(m, r->addr), profile, &only);
        if (!url)
            continue;
        struct dns_resolver *d = dns_edit(c, *head);
        while (d && strcmp(dns_str(c, d->addr), url) != 0)
            d = dns_edit(c, d->next);
        if (d) {
            d->use_with_exit |= r->use_with_exit;
            if (only)
                dns_resolved_note_upgrade(d, only);
            continue;
        }
        struct dns_resolver_ref ref = dns_arena_new(c, resolver);
        d = dns_edit(c, ref);
        if (!d)
            return NULL;
        d->addr = dns_arena_text(c, url);
        d->use_with_exit = r->use_with_exit;
        dns_resolved_note_upgrade(d, only);
        if (!d->addr.off)
            return NULL;
        *tail = ref;
        tail = &d->next;
    }
    return tail;
}
/* Append list's resolvers as written, except DoH-only ones, with their bootstrap addresses. */
static int append_listed(struct dns_config *c, const struct netmap *m, struct nm_resolver_list list,
                         struct dns_resolver_ref *tail)
{
    for (const struct nm_resolver *r = netmap_first(m, list); r; r = netmap_next(m, r)) {
        char profile[DNS_DOH_PROFILE_MAX];
        int only;
        const char *url = dns_doh(netmap_string(m, r->addr), profile, &only);
        if (only)
            continue;
        struct dns_resolver_ref ref = dns_arena_new(c, resolver);
        struct dns_resolver *d = dns_edit(c, ref);
        if (!d)
            return -1;
        *tail = ref;
        d->addr = dns_arena_text(c, netmap_string(m, r->addr));
        d->use_with_exit = r->use_with_exit;
        if (!d->addr.off)
            return -1;
        if (url)
            d->delay_ms = udp_fallback_delay(m, list, r, url);
        for (const struct nm_prefix *p = netmap_first(m, r->bootstrap); p; p = netmap_next(m, p)) {
            struct dns_address *a = append_address(c, &d->bootstrap, &p->prefix);
            if (!a)
                return -1;
            a->answer = 1;
        }
        tail = &d->next;
    }
    return 0;
}
/* The resolvers for list: DoH upgrades first, then the listed addresses. */
static int resolvers(struct dns_config *c, const struct netmap *m, struct nm_resolver_list list,
                     struct dns_resolver_ref *out)
{
    *out = (struct dns_resolver_ref){0};
    struct dns_resolver_ref *tail = append_doh_upgrades(c, m, list, out);
    return tail ? append_listed(c, m, list, tail) : -1;
}
/* Route queries within name to the resolvers rs (none: answer locally), replacing the
 * resolvers of an existing route for name. */
static int set_route(struct dns_config *c, const char *name, struct dns_resolver_ref rs)
{
    struct dns_route *r = dns_edit(c, c->routes);
    while (r && strcmp(dns_str(c, r->name), name) != 0)
        r = dns_edit(c, r->next);
    if (r) {
        r->resolvers = rs;
        return 0;
    }
    struct dns_route_ref ref = dns_arena_new(c, route);
    r = dns_edit(c, ref);
    if (!r)
        return -1;
    r->name = dns_arena_text(c, name);
    if (!r->name.off)
        return -1;
    r->resolvers = rs;
    r->next = c->routes;
    c->routes = ref;
    return 0;
}
static int conn25_route(void *ctx, const char *suffix, const char *app)
{
    struct dns_config *c = ctx;
    char resolver[CONN25_DNS_URL_MAX];
    if (fmt(resolver, sizeof resolver, CONN25_DNS_SCHEME "%s", app) >= sizeof resolver)
        return -1;
    struct dns_resolver_ref ref = dns_arena_new(c, resolver);
    struct dns_resolver *r = dns_edit(c, ref);
    if (!r)
        return -1;
    r->addr = dns_arena_text(c, resolver);
    r->use_with_exit = 1;
    return r->addr.off ? set_route(c, suffix, ref) : -1;
}
/* The tailnet's A and AAAA extra records, as answerable hosts. */
static int extra_records(struct dns_config *c, const struct netmap *m, const struct nm_dns *d)
{
    char name[256];
    for (const struct nm_record *r = netmap_first(m, d->extra_records); r; r = netmap_next(m, r)) {
        const char *type = netmap_string(m, r->type);
        struct netaddr ip;
        if ((*type && strcmp(type, "A") != 0 && strcmp(type, "AAAA") != 0) ||
            netaddr_parse(&ip, netmap_string(m, r->value)) ||
            canonical_fqdn(netmap_string(m, r->name), name))
            continue;
        struct dns_host *h = extra_record_host(c, name);
        const struct netprefix single = prefix_host(&ip);
        struct dns_address *a = h ? append_address(c, &h->addresses, &single) : NULL;
        if (!a)
            return -1;
        a->answer = a->ptr = 1;
    }
    return 0;
}
/* The local zones MagicDNS answers for: the tailnet domain below the self node's name and
 * the reverse zones of the tailnet ranges, NETADDR_TAILSCALE_ULA_RANGE's ip6.arpa zone
 * (unit_dns checks the spelling) and each /16 of NETADDR_CGNAT_RANGE. */
static int tailnet_zones(struct dns_config *c, const char *suffix)
{
    char name[256];
    while (*suffix == '.')
        suffix++;
    size_t len = strlen(suffix);
    while (len && suffix[len - 1] == '.')
        len--;
    if (len < sizeof name) {
        memcpy(name, suffix, len);
        name[len] = 0;
    } else
        name[0] = 0;
    const char *dot = strchr(name, '.');
    suffix = dot ? dot + 1 : name;
    char root[256];
    const struct dns_resolver_ref local = {0};
    if (!*suffix || canonical_fqdn(suffix, root))
        return 0;
    if (set_route(c, root, local) || set_route(c, "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.", local))
        return -1;
    static const struct netprefix cgnat = NETADDR_CGNAT_RANGE;
    for (unsigned i = 0; i < 1u << (16 - cgnat.bits); i++) {
        char reverse[32];
        fmt(reverse, sizeof reverse, "%u.%u.in-addr.arpa.", cgnat.ip[1] + i, cgnat.ip[0]);
        if (set_route(c, reverse, local))
            return -1;
    }
    return 0;
}
static int search_domains(struct dns_config *c, const struct netmap *m, const struct nm_dns *d)
{
    char name[256];
    struct dns_search_ref *tail = &c->search;
    for (const struct nm_text *p = netmap_first(m, d->domains); p; p = netmap_next(m, p)) {
        if (canonical_fqdn(netmap_string(m, p->value), name))
            continue;
        struct dns_search_ref ref = dns_arena_new(c, search);
        struct dns_search *search = dns_edit(c, ref);
        if (!search)
            return -1;
        search->name = dns_arena_text(c, name);
        if (!search->name.off)
            return -1;
        *tail = ref;
        tail = &search->next;
    }
    return 0;
}
int dns_config_set_defaults(struct dns_config *c, const struct netmap *m,
                            struct nm_resolver_list list)
{
    if (!resolvers(c, m, list, &c->defaults))
        return 0;
    /* c->defaults already points at the partial list, so clear all of c. */
    memset(c, 0, sizeof *c);
    return DNS_OVERFLOW;
}

static int force_ipv4_only(const struct netmap *m, const struct nm_node *self)
{
    if (!netmap_node_has_cap(m, self, "force-register-magicdns-ipv4-only"))
        return 0;
    return !flag_env_bool("TS_DEBUG_MAGIC_DNS_DUAL_STACK");
}

/* The self node's and peers' names and addresses, and the OS resolver host. */
static int add_node_hosts(struct dns_config *c, const struct netmap *m, const struct nm_state *s,
                          const struct nm_node *self)
{
    int have4 = 0, have6 = 0;
    if (self)
        for (const struct nm_prefix *p = netmap_first(m, self->addresses); p;
             p = netmap_next(m, p)) {
            have4 |= p->prefix.family == AF_INET;
            have6 |= p->prefix.family == AF_INET6;
        }
    const struct node_answers want = {.v6_only = have6 && !have4,
                                      .aaaa = self ? self->dns_caps & NETMAP_DNS_AAAA : 0};
    if (add_node(c, m, self, want, &c->resolvconf_host))
        return -1;
    const struct dns_host *h = dns_at(c, c->resolvconf_host);
    if (self && self->name.len && h) {
        const char *name = dns_str(c, h->name), *dot = strchr(name, '.');
        c->suffix =
            (struct dns_text_ref){h->name.off + (dot && dot[1] ? (uint32_t)(dot + 1 - name) : 0)};
    }
    for (const struct nm_node *p = netmap_first(m, s->peers); p; p = netmap_next(m, p)) {
        struct dns_host_ref added;
        if (add_node(c, m, p, want, &added))
            return -1;
        /* An absent or invalid self name used to leave the first peer as the OS host. */
        if (!c->resolvconf_host.off)
            c->resolvconf_host = added;
    }
    return 0;
}
/* Give each extra record's name a local route (no upstream) unless a route covers it. */
static int route_extra_records(struct dns_config *c)
{
    for (const struct dns_host *h = dns_at(c, c->hosts); h; h = dns_at(c, h->next)) {
        if (!h->extra)
            continue;
        const char *name = dns_str(c, h->name);
        int covered = 0;
        for (const struct dns_route *r = dns_at(c, c->routes); r; r = dns_at(c, r->next))
            if (dns_name_within(dns_str(c, r->name), name))
                covered = 1;
        if (!covered && set_route(c, name, (struct dns_resolver_ref){0}))
            return -1;
    }
    return 0;
}
int dns_config_from_netmap(struct dns_config *c, const struct netmap *m, enum dns_accept accept,
                           void *mem, size_t len)
{
    if (dns_config_init(c, mem, len))
        return DNS_OVERFLOW;
    const struct nm_state *s = netmap_state(m);
    const struct nm_node *self = netmap_at(m, s->self);
    c->accept_dns =
        accept == DNS_ACCEPT_ON && force_ipv4_only(m, self) ? DNS_ACCEPT_IPV4_ONLY : accept;
    const struct nm_dns *d = netmap_at(m, s->dns);
    if (add_node_hosts(c, m, s, self))
        goto overflow;
    if (!d) {
        if (accept != DNS_ACCEPT_OFF && conn25_dns_routes(m, conn25_route, c))
            goto overflow;
        return 0;
    }
    c->magic = d->proxied;
    if (extra_records(c, m, d))
        goto overflow;
    if (accept == DNS_ACCEPT_OFF)
        return 0;
    if (d->proxied && self && self->name.len && tailnet_zones(c, netmap_string(m, self->name)))
        goto overflow;
    char name[256];
    for (const struct nm_route *r = netmap_first(m, d->routes); r; r = netmap_next(m, r)) {
        struct dns_resolver_ref rs;
        if (canonical_fqdn(netmap_string(m, r->domain), name))
            continue;
        if (resolvers(c, m, r->resolvers, &rs) || set_route(c, name, rs))
            goto overflow;
    }
    if (conn25_dns_routes(m, conn25_route, c) || route_extra_records(c) ||
        resolvers(c, m, d->resolvers, &c->defaults) || search_domains(c, m, d))
        goto overflow;
    return 0;
overflow:
    /* The lists built so far point into the arena, so clear all of c. */
    memset(c, 0, sizeof *c);
    return DNS_OVERFLOW;
}

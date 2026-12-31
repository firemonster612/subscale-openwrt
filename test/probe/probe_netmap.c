/* Canonical netmap oracle: one labelled JSON-array fact per line.
 * Array columns follow the functions below and harness/oracle/fuzz_netmap_summary.go. Nil and
 * empty lists normalize to []; optional nodes, times and booleans retain null.
 * Peers/users/regions sort numerically, DNS routes lexically, other lists retain
 * mapSession order. Timestamps are RFC3339Nano, including original UTC offset. */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/hex.h"
#include "netmap/netmap.h"
#include "probe.h"
#include "proto/json_write.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t memory[1048576];
static char output[262144];
static struct netmap map;
static struct json_w w;
static void str(struct nm_str s)
{
    json_str(&w, netmap_string(&map, s), s.len);
}
static void key32(const uint8_t key[32])
{
    char s[65];
    hex_encode(s, key, 32);
    json_str(&w, s, 64);
}
static void timestamp(struct gotime t, int optional)
{
    if (optional && !t.present) {
        json_null(&w);
        return;
    }
    char s[64];
    size_t n = gotime_format(s, sizeof s, &t);
    json_str(&w, s, n);
}
static void prefixes(struct nm_prefix_list ls, int with_bits);
static void resolver(const struct nm_resolver *r)
{
    json_arr(&w);
    str(r->addr);
    prefixes(r->bootstrap, 0);
    json_bool(&w, r->use_with_exit);
    json_arr_end(&w);
}
static void derp_node(const struct nm_derp_node *n)
{
    json_arr(&w);
    str(n->name);
    json_i64(&w, n->region_id);
    str(n->hostname);
    str(n->certname);
    str(n->ipv4);
    str(n->ipv6);
    json_i64(&w, n->stun_port);
    json_bool(&w, n->stun_only);
    json_i64(&w, n->derp_port);
    json_bool(&w, n->insecure);
    str(n->stun_test_ip);
    json_bool(&w, n->port80);
    json_arr_end(&w);
}
static void ip(const uint8_t bytes[16], unsigned family, char *s, size_t cap)
{
    if (!inet_ntop(family, bytes, s, (socklen_t)cap))
        s[0] = 0;
}
static void texts(struct nm_text_list ls)
{
    json_arr(&w);
    for (const struct nm_text *t = netmap_first(&map, ls); t; t = netmap_next(&map, t))
        str(t->value);
    json_arr_end(&w);
}
/* Prefixes with their /bits, or bare addresses (DNS IPs). */
static void prefixes(struct nm_prefix_list ls, int with_bits)
{
    json_arr(&w);
    for (const struct nm_prefix *p = netmap_first(&map, ls); p; p = netmap_next(&map, p)) {
        char s[320], host[64];
        ip(p->prefix.ip, p->prefix.family, host, sizeof host);
        if (with_bits)
            fmt(s, sizeof s, "%s/%u", host, p->prefix.bits);
        else
            fmt(s, sizeof s, "%s", host);
        json_str(&w, s, strlen(s));
    }
    json_arr_end(&w);
}
static void endpoints(struct nm_endpoint_list ls)
{
    json_arr(&w);
    for (const struct nm_endpoint *ep = netmap_first(&map, ls); ep; ep = netmap_next(&map, ep)) {
        char s[320], host[64];
        ip(ep->ip, ep->family, host, sizeof host);
        const char *zone = netmap_string(&map, ep->zone);
        fmt(s, sizeof s, ep->family == AF_INET ? "%s%s%s:%u" : "[%s%s%s]:%u", host,
            ep->zone.len ? "%" : "", zone, ep->port);
        json_str(&w, s, strlen(s));
    }
    json_arr_end(&w);
}
static void resolvers(struct nm_resolver_list ls)
{
    json_arr(&w);
    for (const struct nm_resolver *r = netmap_first(&map, ls); r; r = netmap_next(&map, r))
        resolver(r);
    json_arr_end(&w);
}
static void records(struct nm_record_list ls)
{
    json_arr(&w);
    for (const struct nm_record *r = netmap_first(&map, ls); r; r = netmap_next(&map, r)) {
        json_arr(&w);
        str(r->name);
        str(r->type);
        str(r->value);
        json_arr_end(&w);
    }
    json_arr_end(&w);
}
static void derp_nodes(struct nm_derp_node_list ls)
{
    json_arr(&w);
    for (const struct nm_derp_node *n = netmap_first(&map, ls); n; n = netmap_next(&map, n))
        derp_node(n);
    json_arr_end(&w);
}
static void node(const struct nm_node *n)
{
    if (!n) {
        json_null(&w);
        return;
    }
    json_arr(&w);
    json_i64(&w, n->id);
    str(n->stable_id);
    str(n->name);
    json_i64(&w, n->user);
    key32(n->key);
    timestamp(n->key_expiry, 0);
    key32(n->disco_key);
    prefixes(n->addresses, 1);
    prefixes(n->allowed_ips, 1);
    endpoints(n->endpoints);
    json_i64(&w, n->home_derp);
    str(n->legacy_derp);
    const struct nm_hostinfo *h = netmap_at(&map, n->hostinfo);
    if (!h)
        json_null(&w);
    else {
        json_arr(&w);
        str(h->hostname);
        str(h->os);
        str(h->osversion);
        json_arr_end(&w);
    }
    if (!n->online)
        json_null(&w);
    else
        json_bool(&w, n->online == 2);
    timestamp(netmap_session_last_seen(n), 1);
    json_bool(&w, n->machine_authorized);
    json_bool(&w, n->expired);
    texts(n->tags);
    prefixes(n->primary_routes, 1);
    json_bool(&w, n->wireguard_only);
    json_i64(&w, n->cap);
    json_i64(&w, n->sharer);
    json_arr_end(&w);
}
static void fact(size_t *used, const char *label)
{
    size_t n = strlen(label);
    if (*used == SIZE_MAX || n + 1 > sizeof output - *used) {
        *used = SIZE_MAX;
        json_w_init(&w, output, 0);
        return;
    }
    memcpy(output + *used, label, n);
    *used += n;
    output[(*used)++] = ':';
    json_w_init(&w, output + *used, sizeof output - *used);
}
static void end_fact(size_t *used)
{
    if (*used == SIZE_MAX || w.overflow || w.len == sizeof output - *used) {
        *used = SIZE_MAX;
        return;
    }
    *used += w.len;
    output[(*used)++] = '\n';
}
static int visible(const struct nm_state *s, int64_t id)
{
    if (!id)
        return 0;
    const struct nm_node *self = netmap_at(&map, s->self);
    if (self && self->user == id)
        return 1;
    for (const struct nm_node *p = netmap_first(&map, s->peers); p; p = netmap_next(&map, p)) {
        if (p->user == id || p->sharer == id)
            return 1;
    }
    return 0;
}
static void dns(const struct nm_dns *d)
{
    struct nm_dns empty = {0};
    if (!d)
        d = &empty;
    json_arr(&w);
    resolvers(d->resolvers);
    json_arr(&w);
    const char *last = NULL;
    for (;;) {
        const struct nm_route *best = NULL;
        for (const struct nm_route *r = netmap_first(&map, d->routes); r;
             r = netmap_next(&map, r)) {
            const char *name = netmap_string(&map, r->domain);
            if ((!last || strcmp(name, last) > 0) &&
                (!best || strcmp(name, netmap_string(&map, best->domain)) < 0))
                best = r;
        }
        if (!best)
            break;
        json_arr(&w);
        str(best->domain);
        resolvers(best->resolvers);
        json_arr_end(&w);
        last = netmap_string(&map, best->domain);
    }
    json_arr_end(&w);
    resolvers(d->fallback);
    texts(d->domains);
    json_bool(&w, d->proxied);
    prefixes(d->nameservers, 0);
    texts(d->cert_domains);
    records(d->extra_records);
    texts(d->exit_filtered);
    json_arr_end(&w);
}
static void decimal(struct nm_str text)
{
    char s[64];
    double value = text.len ? strtod(netmap_string(&map, text), NULL) : 0;
    /* %.17g is an exact roundtrip, while Go's encoding/json is shortest.
     * Numbers are represented as strings of their binary64 bits in the oracle. */
    uint64_t bits;
    memcpy(&bits, &value, 8);
    fmt(s, sizeof s, "%016llx", (unsigned long long)bits);
    json_str(&w, s, 16);
}
static void derp(const struct nm_derp *d)
{
    if (!d) {
        json_null(&w);
        return;
    }
    json_arr(&w);
    json_bool(&w, d->omit_default);
    json_arr(&w);
    int64_t last = INT64_MIN;
    int first = 1;
    for (;;) {
        const struct nm_region *best = NULL;
        for (const struct nm_region *r = netmap_first(&map, d->regions); r;
             r = netmap_next(&map, r)) {
            if ((first || r->map_id > last) && (!best || r->map_id < best->map_id))
                best = r;
        }
        if (!best)
            break;
        json_arr(&w);
        json_i64(&w, best->map_id);
        json_i64(&w, best->region_id);
        str(best->code);
        str(best->name);
        decimal(best->latitude);
        decimal(best->longitude);
        json_bool(&w, best->avoid);
        json_bool(&w, best->no_measure);
        derp_nodes(best->nodes);
        json_arr_end(&w);
        last = best->map_id;
        first = 0;
    }
    json_arr_end(&w);
    json_arr_end(&w);
}
void probe_netmap_apply(const struct probe_req *r)
{
    size_t n, mn;
    const uint8_t *p = probe_field(r, "hex", &n), *mem = probe_field(r, "mem", &mn);
    size_t size = sizeof memory;
    if (mem) {
        if (mn != 4) {
            probe_err("invalid");
            return;
        }
        size = be32(mem);
    }
    if (size > sizeof memory) {
        probe_err("overflow");
        return;
    }
    netmap_init(&map, memory, size);
    netmap_set_time(&map, 1700000000, 123456789);
    while (n) {
        if (n < 4) {
            probe_err("invalid");
            return;
        }
        size_t len = be32(p);
        p += 4;
        n -= 4;
        if (len > n) {
            probe_err("invalid");
            return;
        }
        for (size_t i = 0; i < len;) {
            size_t chunk = (i % 127) + 1;
            if (chunk > len - i)
                chunk = len - i;
            netmap_feed(&map, p + i, chunk);
            i += chunk;
        }
        int rc = netmap_end(&map);
        if (rc < 0) {
            probe_err(rc == NETMAP_OVERFLOW ? "overflow" : "invalid");
            return;
        }
        p += len;
        n -= len;
    }
    const struct nm_state *s = netmap_state(&map);
    size_t used = 0;
    fact(&used, "domain");
    str(s->domain);
    end_fact(&used);
    fact(&used, "self");
    node(netmap_self(&map));
    end_fact(&used);
    for (const struct nm_node *p = netmap_first(&map, s->peers); p; p = netmap_next(&map, p)) {
        fact(&used, "peer");
        node(p);
        end_fact(&used);
    }
    for (const struct nm_user *u = netmap_first(&map, s->users); u; u = netmap_next(&map, u)) {
        if (visible(s, u->id)) {
            fact(&used, "user");
            json_arr(&w);
            json_i64(&w, u->id);
            str(u->login);
            str(u->display);
            str(u->picture);
            texts(u->groups);
            json_arr_end(&w);
            end_fact(&used);
        }
    }
    fact(&used, "derp");
    derp(netmap_at(&map, s->derp));
    end_fact(&used);
    fact(&used, "dns");
    dns(netmap_at(&map, s->dns));
    end_fact(&used);
    if (used == SIZE_MAX)
        probe_err("overflow");
    else
        probe_hex((const uint8_t *)output, used);
}

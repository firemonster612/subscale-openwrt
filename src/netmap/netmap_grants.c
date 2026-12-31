/* Application capability grants: which grants the packet filter gives a peer, as WhoIs
 * reports them and as permission checks ask, after wgengine/filter.CapsWithValues.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_grants.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_policy.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What one scan of the grants does with each capability it meets. */
enum cap_scan {
    CAP_NAMES,  /* keep in next the least name after after */
    CAP_PROBE,  /* note in found whether want is granted, and with which values */
    CAP_VALUES, /* write want's values to writer */
};
/* What a probe found of want: not granted; granted with a nil slice first and nothing
 * since; or granted with values (an empty array counts). */
enum cap_found {
    CAP_ABSENT,
    CAP_NIL,
    CAP_ARRAY,
};
struct cap_query {
    const struct netmap *map;
    const struct nm_node *node;
    struct netaddr src, dst;
    enum cap_scan scan;
    const char *after, *want;
    char *next;
    struct json_w *writer;
    enum cap_found found;
};
/* capMatchesFunc (wgengine/filter/filter.go:294-312) keeps only IP sources; a cap:
 * source, stored as NETMAP_FILTER_NONE, matches nothing here. */
static int source_matches(const struct cap_query *q, const struct nm_filter_rule *rule)
{
    for (const struct nm_filter_addr *a = netmap_first(q->map, rule->srcs); a;
         a = netmap_next(q->map, a))
        if (netmap_policy_contains(a, &q->src))
            return 1;
    return 0;
}
static unsigned destination_matches(const struct cap_query *q, const char *grant, size_t len)
{
    size_t n, cursor = 0, size;
    const char *dsts = json_value_member(grant, len, "Dsts", &n), *v;
    unsigned matches = 0;
    while (dsts && (v = json_value_item(dsts, n, &cursor, &size))) {
        char text[80];
        struct netprefix prefix;
        if (!json_value_string(v, size, text, sizeof text) && !prefix_parse(&prefix, text))
            matches += prefix_contains(&prefix, &q->dst) != 0;
    }
    return matches;
}
static void cap_value(struct cap_query *q, const char *name, const char *v, size_t n)
{
    if (!*name ||
        (q->node->unsigned_peer_api_only && strcmp(name, "https://tailscale.com/cap/ingress") != 0))
        return;
    if (q->scan == CAP_NAMES) {
        if (strcmp(name, q->after) > 0 && (!*q->next || strcmp(name, q->next) < 0))
            fmt_copy(q->next, JSON_KEY_MAX, name);
        return;
    }
    if (strcmp(name, q->want) != 0)
        return;
    if (q->scan == CAP_PROBE) {
        /* The first slice's nilness survives later empty appends. Any actual
         * value makes the resulting slice non-nil. */
        if (q->found == CAP_ABSENT || (v && *v == '[' && n > 2))
            q->found = v && *v == '[' ? CAP_ARRAY : CAP_NIL;
        return;
    }
    if (!v || *v != '[')
        return;
    size_t cursor = 0, len;
    const char *item;
    while ((item = json_value_item(v, n, &cursor, &len)))
        json_raw(q->writer, item, len);
}
static void grant_caps(struct cap_query *q, const char *grant, size_t n)
{
    size_t len, cursor = 0, size;
    const char *caps = json_value_member(grant, n, "Caps", &len), *v;
    char name[JSON_KEY_MAX];
    while (caps && (v = json_value_item(caps, len, &cursor, &size)))
        if (!json_value_string(v, size, name, sizeof name))
            cap_value(q, name, NULL, 0);
    caps = json_value_member(grant, n, "CapMap", &len);
    cursor = 0;
    while (caps && (v = json_value_next(caps, len, &cursor, name, sizeof name, &size)))
        cap_value(q, name, v, size);
}
static void scan_grants(struct cap_query *q)
{
    for (const struct nm_filter_group *g = netmap_first(q->map, netmap_state(q->map)->filters); g;
         g = netmap_next(q->map, g))
        for (const struct nm_filter_rule *r = netmap_first(q->map, g->rules); r;
             r = netmap_next(q->map, r)) {
            if (!source_matches(q, r))
                continue;
            size_t cursor = 0, n;
            const char *grant, *grants = netmap_string(q->map, r->grants);
            while ((grant = json_value_item(grants, r->grants.len, &cursor, &n))) {
                unsigned matches = destination_matches(q, grant, n);
                for (unsigned i = 0; i < matches; i++)
                    grant_caps(q, grant, n);
            }
        }
}
static int cap_query_init(struct cap_query *q, const struct netmap *m, const struct nm_node *node,
                          const struct netaddr *source, const struct netaddr *destination)
{
    const struct nm_prefix *src = netmap_first(m, node->addresses);
    if (!src || !netmap_policy_usable(m))
        return 0;
    q->map = m;
    q->node = node;
    if (source)
        q->src = *source;
    else {
        q->src.family = src->prefix.family;
        memcpy(q->src.ip, src->prefix.ip, sizeof q->src.ip);
    }
    if (destination)
        q->dst = *destination;
    else {
        const struct nm_node *self = netmap_self(m);
        for (const struct nm_prefix *p = self ? netmap_first(m, self->addresses) : NULL; p;
             p = netmap_next(m, p))
            if (p->prefix.family == q->src.family && prefix_is_single(&p->prefix)) {
                q->dst.family = p->prefix.family;
                memcpy(q->dst.ip, p->prefix.ip, sizeof q->dst.ip);
                break;
            }
    }
    return 1;
}
int netmap_grants_has(const struct netmap *m, const struct nm_node *node,
                      const struct netaddr *source, const char *cap)
{
    struct cap_query q = {.scan = CAP_PROBE, .want = cap};
    if (!cap_query_init(&q, m, node, source, NULL))
        return 0;
    scan_grants(&q);
    return q.found != CAP_ABSENT;
}
int netmap_grants_has_any_address(const struct netmap *m, const struct nm_node *node,
                                  const char *cap)
{
    for (const struct nm_prefix *a = netmap_first(m, node->addresses); a; a = netmap_next(m, a)) {
        struct netaddr ip = prefix_addr(&a->prefix);
        if (netmap_grants_has(m, node, &ip, cap))
            return 1;
    }
    return 0;
}
int netmap_grants_values(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                         const struct netaddr *source, const char *cap)
{
    struct cap_query q = {.scan = CAP_PROBE, .want = cap, .writer = w};
    if (!cap_query_init(&q, m, node, source, NULL))
        return 0;
    scan_grants(&q);
    if (q.found == CAP_ABSENT)
        return 0;
    json_arr(w);
    if (q.found == CAP_ARRAY) {
        q.scan = CAP_VALUES;
        scan_grants(&q);
    }
    json_arr_end(w);
    return 1;
}
void netmap_grants_json(struct json_w *w, const struct netmap *m, const struct nm_node *node,
                        const struct netaddr *destination)
{
    struct cap_query q = {.writer = w};
    if (!cap_query_init(&q, m, node, NULL, destination)) {
        json_null(w);
        return;
    }
    char after[JSON_KEY_MAX] = "", next[JSON_KEY_MAX] = "";
    int any = 0;
    q.after = after;
    q.next = next;
    q.want = next;
    for (;;) {
        next[0] = 0;
        q.scan = CAP_NAMES;
        scan_grants(&q);
        if (!*next)
            break;
        if (!any++)
            json_obj(w);
        json_key(w, next);
        q.scan = CAP_PROBE;
        q.found = CAP_ABSENT;
        scan_grants(&q);
        if (q.found != CAP_ARRAY)
            json_null(w);
        else {
            json_arr(w);
            q.scan = CAP_VALUES;
            scan_grants(&q);
            json_arr_end(w);
        }
        fmt_copy(after, sizeof after, next);
    }
    if (any)
        json_obj_end(w);
    else
        json_null(w);
}

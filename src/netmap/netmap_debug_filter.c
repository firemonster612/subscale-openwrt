/* The original ACL rules and their compiled diagnostic matches.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_policy.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

struct debug_range {
    uint8_t first[16], last[16], family, done, wildcard;
};

static struct debug_range range(const struct nm_filter_addr *a)
{
    struct debug_range r = {.family = a->family,
                            .done = a->has_bits || a->family == NETMAP_FILTER_NONE};
    memcpy(r.first, a->first_ip, 16);
    memcpy(r.last, a->last_ip, 16);
    if (a->family == NETMAP_FILTER_ANY) {
        r.family = AF_INET;
        r.wildcard = 1;
        memset(r.last, 255, 4);
    }
    return r;
}

static int next_prefix(struct debug_range *r, struct netprefix *p)
{
    if (r->done)
        return 0;
    unsigned bytes = netaddr_ip_len(r->family);
    *p = (struct netprefix){.family = r->family, .bits = (uint8_t)(bytes * 8)};
    memcpy(p->ip, r->first, 16);
    uint8_t end[16];
    memcpy(end, r->first, 16);
    while (p->bits) {
        unsigned bit = p->bits - 1, i = bit / 8;
        uint8_t mask = (uint8_t)(1u << (7 - bit % 8));
        if (r->first[i] & mask)
            break;
        end[i] |= mask;
        if (memcmp(end, r->last, bytes) > 0) {
            end[i] &= (uint8_t)~mask;
            break;
        }
        p->bits--;
    }
    r->done = !memcmp(end, r->last, bytes);
    if (!r->done) {
        memcpy(r->first, end, 16);
        for (unsigned i = bytes; i;) {
            i--;
            r->first[i]++;
            if (r->first[i])
                break;
        }
    } else if (r->wildcard) {
        r->family = AF_INET6;
        r->done = r->wildcard = 0;
        memset(r->first, 0, 16);
        memset(r->last, 255, 16);
    }
    return 1;
}

static void match_addresses(struct json_w *w, const struct netmap *m,
                            const struct nm_filter_rule *rule)
{
    json_key(w, "Srcs");
    json_arr(w);
    for (const struct nm_filter_addr *a = netmap_first(m, rule->srcs); a; a = netmap_next(m, a)) {
        struct debug_range r = range(a);
        struct netprefix p;
        char text[64];
        while (next_prefix(&r, &p)) {
            prefix_format(&p, text, sizeof text);
            json_str(w, text, strlen(text));
        }
    }
    json_arr_end(w);
    json_key(w, "SrcCaps");
    int any = 0;
    for (const struct nm_filter_addr *a = netmap_first(m, rule->srcs); a; a = netmap_next(m, a))
        if (a->cap) {
            if (!any)
                json_arr(w);
            any++;
            const char *cap = netmap_policy_cap(m, a);
            json_str(w, cap, strlen(cap));
        }
    if (any)
        json_arr_end(w);
    else
        json_null(w);
}

static void match_destinations(struct json_w *w, const struct netmap *m,
                               const struct nm_filter_rule *rule)
{
    json_key(w, "Dsts");
    json_arr(w);
    for (const struct nm_filter_addr *a = netmap_first(m, rule->dsts); a; a = netmap_next(m, a)) {
        struct debug_range r = range(a);
        struct netprefix p;
        char text[64];
        while (next_prefix(&r, &p)) {
            prefix_format(&p, text, sizeof text);
            json_obj(w);
            json_key_str(w, "Net", text);
            json_key(w, "Ports");
            json_obj(w);
            json_key_u64(w, "First", a->first_port);
            json_key_u64(w, "Last", a->last_port);
            json_obj_end(w);
            json_obj_end(w);
        }
    }
    json_arr_end(w);
}

static void cap_match(struct json_w *w, const char *dst, size_t dn, const char *cap,
                      const char *values, size_t vn)
{
    json_obj(w);
    json_key(w, "Dst");
    json_raw(w, dst, dn);
    json_key_str(w, "Cap", cap);
    json_key(w, "Values");
    if (values)
        json_raw(w, values, vn);
    else
        json_null(w);
    json_obj_end(w);
}

static void match_caps(struct json_w *w, const struct netmap *m, struct nm_str grants)
{
    size_t cursor = 0, gn;
    const char *g;
    json_key(w, "Caps");
    json_arr(w);
    while ((g = json_value_item(netmap_string(m, grants), grants.len, &cursor, &gn))) {
        size_t n, dc = 0, dn;
        const char *dsts = json_value_member(g, gn, "Dsts", &n), *dst;
        while (dsts && (dst = json_value_item(dsts, n, &dc, &dn))) {
            size_t cn, cc = 0, vn;
            const char *caps = json_value_member(g, gn, "Caps", &cn), *v;
            char name[JSON_KEY_MAX];
            while (caps && (v = json_value_item(caps, cn, &cc, &vn)))
                if (!json_value_string(v, vn, name, sizeof name))
                    cap_match(w, dst, dn, name, NULL, 0);
            caps = json_value_member(g, gn, "CapMap", &cn);
            cc = 0;
            while (caps && (v = json_value_next(caps, cn, &cc, name, sizeof name, &vn)))
                cap_match(w, dst, dn, name, v, vn);
        }
    }
    json_arr_end(w);
}

static void match_json(struct json_w *w, const struct netmap *m, const struct nm_filter_rule *r)
{
    json_obj(w);
    json_key(w, "IPProto");
    size_t n;
    const char *v =
        json_value_member(netmap_string(m, r->rule_json), r->rule_json.len, "IPProto", &n);
    if (v && n > 2 && *v == '[') {
        json_arr(w);
        size_t cursor = 0, pn;
        const char *proto;
        while ((proto = json_value_item(v, n, &cursor, &pn))) {
            int64_t number;
            if (!json_parse_i64(proto, pn, &number) && number >= 0 && number <= 255)
                json_i64(w, number);
        }
        json_arr_end(w);
    } else
        json_raw(w, "[6,17,1,58]", 11);
    match_addresses(w, m, r);
    match_destinations(w, m, r);
    match_caps(w, m, r->grants);
    json_obj_end(w);
}

int netmap_debug_filter_step(struct json_w *w, const struct netmap *m,
                             struct netmap_debug_filter_cursor *c)
{
    if (!c->started) {
        json_arr(w);
        c->group = netmap_state(m)->filters.first;
        c->commit = m->commit;
        c->started = 1;
    } else if (c->commit != m->commit) {
        w->overflow = 1;
        return 0;
    }
    while (c->group.off && !c->rule.off) {
        const struct nm_filter_group *g = netmap_at(m, c->group);
        c->group = g->next;
        c->rule = g->rules.first;
    }
    const struct nm_filter_rule *r = netmap_at(m, c->rule);
    if (!r) {
        json_arr_end(w);
        return 0;
    }
    if (c->matches)
        match_json(w, m, r);
    else
        netmap_json_filter_rule(w, m, r);
    c->rule = r->next;
    return 1;
}

void netmap_debug_filter_matches(struct json_w *w, const struct netmap *m)
{
    struct netmap_debug_filter_cursor c = {.matches = 1};
    while (!w->overflow && netmap_debug_filter_step(w, m, &c))
        ;
}

/* Encode the network map's original ACL rules.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>

static void raw_member(struct json_w *w, const char *text, size_t len, const char *key)
{
    size_t n;
    const char *v = json_value_member(text, len, key, &n);
    if (v && n > 2 && !json_value_is_null(v, n)) {
        json_key(w, key);
        json_raw(w, v, n);
    }
}

void netmap_json_filter_rule(struct json_w *w, const struct netmap *m,
                             const struct nm_filter_rule *r)
{
    const char *raw = netmap_string(m, r->rule_json);
    if (!r->rule_json.len) {
        w->overflow = 1;
        return;
    }
    size_t n;
    const char *srcs = json_value_member(raw, r->rule_json.len, "SrcIPs", &n);
    json_obj(w);
    json_key(w, "SrcIPs");
    if (srcs)
        json_raw(w, srcs, n);
    else
        json_null(w);
    raw_member(w, raw, r->rule_json.len, "SrcBits");
    raw_member(w, raw, r->rule_json.len, "DstPorts");
    raw_member(w, raw, r->rule_json.len, "IPProto");
    raw_member(w, raw, r->rule_json.len, "CapGrant");
    json_obj_end(w);
}

void netmap_json_filter_rules(struct json_w *w, const struct netmap *m)
{
    json_arr(w);
    for (const struct nm_filter_group *g = netmap_first(m, netmap_state(m)->filters); g;
         g = netmap_next(m, g))
        for (const struct nm_filter_rule *r = netmap_first(m, g->rules); r; r = netmap_next(m, r))
            netmap_json_filter_rule(w, m, r);
    json_arr_end(w);
}

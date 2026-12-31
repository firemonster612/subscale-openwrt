/* NetworkMap JSON sections shared by the debug API and the network map cache.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/base32.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/lit.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <string.h>

void netmap_json_derp(struct json_w *w, const struct netmap *m, const struct nm_derp *d)
{
    if (!d) {
        json_null(w);
        return;
    }
    json_obj(w);
    if (d->home_params.len) {
        json_key(w, "HomeParams");
        json_raw(w, netmap_string(m, d->home_params), d->home_params.len);
    }
    json_key(w, "Regions");
    if (!d->regions.nonnil)
        json_null(w);
    else {
        json_obj(w);
        for (const struct nm_region *r = netmap_first(m, d->regions); r; r = netmap_next(m, r)) {
            char id[32];
            fmt(id, sizeof id, "%lld", (long long)r->map_id);
            json_key(w, id);
            netmap_json_derp_region(w, m, r);
        }
        json_obj_end(w);
    }
    if (d->omit_default)
        json_key_bool(w, "omitDefaultRegions", 1);
    json_obj_end(w);
}

void netmap_json_ssh(struct json_w *w, const struct netmap *m)
{
    struct nm_str policy = netmap_state(m)->ssh_policy;
    if (policy.len)
        json_raw(w, netmap_string(m, policy), policy.len);
    else
        json_null(w);
}

void netmap_json_tka_head(struct json_w *w, const struct netmap *m)
{
    /* Without Tailnet Lock, tka.AUMHash marshals as this placeholder. */
    if (!UTS_HAS_TAILNETLOCK) {
        json_str(w, LIT("<tailnet-lock-omitted>"));
        return;
    }
    struct tka_hash head = {0};
    char text[53];
    if (m)
        netmap_tka(m, &head);
    base32_encode(text, head.b, sizeof head.b);
    json_str(w, text, strlen(text));
}

static void legacy_health(struct json_w *w, const char *text, size_t len)
{
    char key[sizeof "health-" + 64];
    const char *after = NULL, *msg;
    size_t n;
    json_obj(w);
    while ((msg = json_value_next_key(text, len, after, key, sizeof key, &n))) {
        json_key(w, key);
        json_raw(w, msg, n);
        after = key;
    }
    json_obj_end(w);
}
void netmap_json_display_messages(struct json_w *w, const struct netmap *m)
{
    const struct nm_state *s = m ? netmap_state(m) : NULL;
    if (s && s->display_messages.len)
        json_raw(w, netmap_string(m, s->display_messages), s->display_messages.len);
    else if (s && s->legacy_health.len)
        legacy_health(w, netmap_string(m, s->legacy_health), s->legacy_health.len);
    else
        json_null(w);
}
void netmap_json_misc(struct json_w *w, const struct netmap *m)
{
    const struct nm_state *s = netmap_state(m);
    json_key(w, "DisplayMessages");
    netmap_json_display_messages(w, m);
    struct tka_hash head;
    json_key_bool(w, "TKAEnabled", netmap_tka(m, &head));
    json_key(w, "TKAHead");
    netmap_json_tka_head(w, m);
    json_key_str(w, "Domain", netmap_string(m, s->domain));
    json_key(w, "DomainAuditLogID");
    json_str(w, netmap_string(m, s->domain_audit_log_id), s->domain_audit_log_id.len);
}

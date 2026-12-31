/* Serialize diagnostic netmaps and peer discovery keys from the published backend.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/key_private.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_key.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The first peer after the one with ID after (INT64_MIN: before the first), in ID order. */
static const struct nm_node *peer_after(const struct netmap *m, int64_t after)
{
    const struct nm_node *p = m ? netmap_first(m, netmap_state(m)->peers) : NULL;
    while (p && p->id <= after)
        p = netmap_next(m, p);
    return p;
}

enum {
    KEYS_OPEN,
    KEYS_ENTRIES
};
int ipn_debug_peer_keys_step(struct json_w *w, struct ipn_debug_cursor *c)
{
    if (c->part == KEYS_OPEN) {
        json_obj(w);
        c->part = KEYS_ENTRIES;
        c->after = INT64_MIN;
        return 1;
    }
    const struct nm_node *p = peer_after(ipn_netmap(), c->after);
    if (!p) {
        json_obj_end(w);
        return 0;
    }
    char name[80], value[80];
    key_node_text(name, netmap_node_key(p));
    key_disco_text(value, netmap_node_disco_key(p));
    json_key_str(w, name, value);
    c->after = p->id;
    return 1;
}

/* NetworkMap field order, also used for the exact reflect field names in omitFields. */
enum netmap_field {
    MAP_OPEN,
    MAP_CACHED,
    MAP_SELF,
    MAP_CAPS,
    MAP_NODE_KEY,
    MAP_MACHINE_KEY,
    MAP_PEERS,
    MAP_DNS,
    MAP_FILTER,
    MAP_FILTER_RULES,
    MAP_SSH,
    MAP_COLLECT,
    MAP_DERP,
    MAP_MESSAGES,
    MAP_TKA,
    MAP_TKA_HEAD,
    MAP_DOMAIN,
    MAP_AUDIT,
    MAP_USERS,
    MAP_END
};
static const char *const fields[] = {
    [MAP_CACHED] = "Cached",
    [MAP_SELF] = "SelfNode",
    [MAP_CAPS] = "AllCaps",
    [MAP_NODE_KEY] = "NodeKey",
    [MAP_MACHINE_KEY] = "MachineKey",
    [MAP_PEERS] = "Peers",
    [MAP_DNS] = "DNS",
    [MAP_FILTER] = "PacketFilter",
    [MAP_FILTER_RULES] = "PacketFilterRules",
    [MAP_SSH] = "SSHPolicy",
    [MAP_COLLECT] = "CollectServices",
    [MAP_DERP] = "DERPMap",
    [MAP_MESSAGES] = "DisplayMessages",
    [MAP_TKA] = "TKAEnabled",
    [MAP_TKA_HEAD] = "TKAHead",
    [MAP_DOMAIN] = "Domain",
    [MAP_AUDIT] = "DomainAuditLogID",
    [MAP_USERS] = "UserProfiles",
};
_Static_assert(MAP_END < 32, "NetworkMap fields fit in omitFields");
uint32_t ipn_debug_netmap_field(const char *name)
{
    for (unsigned i = 1; i < MAP_END; i++)
        if (!strcmp(name, fields[i]))
            return 1u << i;
    return 0;
}
static void caps(struct json_w *w, const struct netmap *m, const struct nm_node *self)
{
    json_arr(w);
    if (self) {
        const char *obj = netmap_string(m, self->capmap);
        const char *after = NULL;
        char name[2049];
        size_t n;
        while (json_value_next_key(obj, self->capmap.len, after, name, sizeof name, &n)) {
            json_str(w, name, strlen(name));
            after = name;
        }
    }
    json_arr_end(w);
}
static void node_key(struct json_w *w, const struct node_public *key)
{
    char text[KEY_NODE_TEXT_MAX];
    key_node_text(text, key);
    json_str(w, text, strlen(text));
}
static void machine_key(struct json_w *w, const struct machine_public *key)
{
    char text[KEY_MACHINE_TEXT_MAX];
    key_machine_text(text, key);
    json_str(w, text, strlen(text));
}
static void text_field(struct json_w *w, const struct netmap *m, struct nm_str val)
{
    json_str(w, m ? netmap_string(m, val) : "", m ? val.len : 0);
}
/* Zeroed fields keep their Go JSON encoding, including null versus an empty map or slice. */
static void value(struct json_w *w, const struct netmap *m, const struct ipn_debug_cursor *c)
{
    const struct nm_state empty = {0};
    const struct nm_state *s = m ? netmap_state(m) : &empty;
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    switch (c->part) {
    case MAP_CACHED:
        json_bool(w, m && netmap_is_cached(m));
        break;
    case MAP_SELF:
        if (self)
            netmap_json_node_view(w, m, self);
        else
            json_null(w);
        break;
    case MAP_CAPS:
        caps(w, m, self);
        break;
    case MAP_NODE_KEY: {
        struct node_public key = {0};
        if (m && c->candidate)
            key_node_public(&key, ipn_node_key());
        node_key(w, self && !c->candidate ? netmap_node_key(self) : &key);
        break;
    }
    case MAP_MACHINE_KEY: {
        struct machine_public key = {0};
        if (m && !c->candidate)
            ipn_machine_public(&key);
        machine_key(w, &key);
        break;
    }
    case MAP_DNS:
        netmap_json_dns(w, m, m ? netmap_at(m, s->dns) : NULL);
        break;
    case MAP_FILTER:
        if (m && (!c->candidate || s->filters.first.off))
            netmap_debug_filter_matches(w, m);
        else
            json_null(w);
        break;
    case MAP_FILTER_RULES:
        if (m && (!c->candidate || s->filters.first.off))
            netmap_json_filter_rules(w, m);
        else
            json_null(w);
        break;
    case MAP_SSH:
        if (m)
            netmap_json_ssh(w, m);
        else
            json_null(w);
        break;
    case MAP_COLLECT:
        json_bool(w, s->debug_collect_services == 2);
        break;
    case MAP_DERP:
        netmap_json_derp(w, m, m ? netmap_at(m, s->derp) : NULL);
        break;
    case MAP_MESSAGES:
        netmap_json_display_messages(w, m);
        break;
    case MAP_TKA: {
        struct tka_hash head;
        json_bool(w, m && netmap_tka(m, &head));
        break;
    }
    case MAP_TKA_HEAD:
        netmap_json_tka_head(w, m);
        break;
    case MAP_DOMAIN:
        text_field(w, m, s->domain);
        break;
    case MAP_AUDIT:
        text_field(w, m, s->domain_audit_log_id);
        break;
    default:
        json_null(w);
        break;
    }
}
static int referenced_user(const struct netmap *m, int64_t id)
{
    const struct nm_node *self = netmap_self(m);
    if (self && self->user == id)
        return 1;
    for (const struct nm_node *p = peer_after(m, INT64_MIN); p; p = netmap_next(m, p))
        if (p->user == id || p->sharer == id)
            return 1;
    return 0;
}
enum {
    LIST_OPEN = 1,
    LIST_HAS_USERS
};
static int user_step(struct json_w *w, const struct netmap *m, struct ipn_debug_cursor *c)
{
    const struct nm_user *best = NULL;
    for (const struct nm_user *u = netmap_first(m, netmap_state(m)->users); u;
         u = netmap_next(m, u))
        if ((c->opened == LIST_OPEN || netmap_json_user_cmp(c->after, u->id) < 0) &&
            (!best || netmap_json_user_cmp(u->id, best->id) < 0) &&
            (!c->candidate || (u->id && referenced_user(m, u->id))))
            best = u;
    if (!best) {
        json_obj_end(w);
        return 0;
    }
    char id[32];
    fmt(id, sizeof id, "%lld", (long long)best->id);
    json_key(w, id);
    netmap_json_user(w, m, best);
    c->after = best->id;
    c->opened = LIST_HAS_USERS;
    return 1;
}
static int list_step(struct json_w *w, const struct netmap *m, struct ipn_debug_cursor *c)
{
    if (!c->opened) {
        json_key(w, fields[c->part]);
        if (c->part == MAP_PEERS)
            json_arr(w);
        else
            json_obj(w);
        c->opened = LIST_OPEN;
        c->after = INT64_MIN;
        return 1;
    }
    if (c->part == MAP_USERS)
        return user_step(w, m, c);
    const struct nm_node *p = peer_after(m, c->after);
    if (!p) {
        json_arr_end(w);
        return 0;
    }
    netmap_json_node_view(w, m, p);
    c->after = p->id;
    return 1;
}
int ipn_debug_netmap_step(struct json_w *w, struct ipn_debug_cursor *c, const struct netmap *m)
{
    if (!m) {
        w->overflow = 1;
        return 0;
    }
    if (c->part == MAP_OPEN)
        json_obj(w);
    else if (c->part == MAP_END) {
        json_obj_end(w);
        return 0;
    } else {
        int omit = (c->omit & (1u << c->part)) != 0;
        if (!omit && (c->part == MAP_PEERS || c->part == MAP_USERS)) {
            if (list_step(w, m, c))
                return 1;
            c->opened = 0;
        } else {
            json_key(w, fields[c->part]);
            value(w, omit ? NULL : m, c);
        }
    }
    c->part++;
    return 1;
}

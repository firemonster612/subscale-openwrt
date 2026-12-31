/* Parse a MapResponse into the staging bank by walking the schema in
 * netmap_schema.c: field lookup and the per-token state machine; netmap_scalar.c
 * decodes values.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bitset.h"
#include "base/feature.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_ssh.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const struct nm_field *lookup(enum nm_schema schema, const char *s, size_t n)
{
    const struct nm_layout *l = &netmap_layouts[schema];
    /* Exact case only: servers send the tags tailcfg declares. */
    for (unsigned i = 0; i < l->count; i++)
        if (strlen(l->fields[i].name) == n && !memcmp(l->fields[i].name, s, n))
            return &l->fields[i];
    return NULL;
}
/* The deepest JSON nesting a MapResponse may reach; deeper input is malformed. */
enum {
    NETMAP_DEPTH_MAX = 65
};
/* One open JSON object or array of the response being parsed. */
struct nm_frame {
    uint64_t hash, hash_key;
    const struct nm_field *field;
    nm_off object, tail, target;
    struct nm_str key;
    uint8_t schema, kind;
};
/* The open frames, the parse's depth of them. */
static struct nm_frame frames[NETMAP_DEPTH_MAX];

static int push(struct netmap_parse *p, struct nm_frame frame)
{
    if (p->depth == NETMAP_DEPTH_MAX)
        return -1;
    frames[p->depth++] = frame;
    if (frame.schema == NETMAP_S_NODE || frame.schema == NETMAP_S_PATCH)
        netmap_metadata_begin(p, frame.object);
    if (frame.schema == NETMAP_S_FILTER_RULE)
        netmap_rule_capture_begin(p, frame.object);
    return 0;
}
static void append(struct netmap *m, struct nm_frame *frame, nm_off off)
{
    struct nm_list *list = netmap_stage(m, frame->target);
    if (frame->tail)
        *netmap_stage_link(m, frame->tail) = off;
    else
        list->off = off;
    frame->tail = off;
}
static int value(struct netmap_parse *p, nm_off object, const struct nm_field *f,
                 const struct nm_tok *k)
{
    struct netmap *m = p->map;
    enum json_tok t = k->t;
    if (f->type == NETMAP_T_DNS_CAPS) {
        if (t == JSON_NULL)
            return 0;
        if (t != JSON_OBJ)
            return -1;
        ((struct nm_node *)netmap_stage(m, object))->present |= f->bit;
        *(uint8_t *)netmap_stage(m, object + f->offset) = 0;
        return push(p, (struct nm_frame){.object = object + f->offset, .kind = NETMAP_T_DNS_CAPS});
    }
    if (t == JSON_NULL)
        return 0;
    if (f->type == NETMAP_T_RAW || f->type == NETMAP_T_SSH_POLICY) {
        if (f->type == NETMAP_T_SSH_POLICY) {
            p->ssh_update = 1;
            ((struct nm_response *)netmap_stage(m, object))->ssh_policy_set = 1;
        }
        netmap_metadata_raw(p, object + f->offset, k,
                            f->type == NETMAP_T_SSH_POLICY ? SSH_POLICY_MAX : NETMAP_METADATA_MAX);
        if (t == JSON_OBJ || t == JSON_ARR)
            return push(p, (struct nm_frame){0});
        return m->error != 0;
    }
    if (f->type == NETMAP_T_EMBED) {
        if (t != JSON_OBJ)
            return -1;
        return push(p,
                    (struct nm_frame){.object = object + f->offset,
                                      .schema = f->schema,
                                      .kind = NETMAP_T_OBJECT});
    }
    if (f->type == NETMAP_T_PROTOS || f->type == NETMAP_T_OLDBITS) {
        if (t != JSON_ARR)
            return -1;
        if (f->type == NETMAP_T_PROTOS) {
            struct nm_filter_rule *r = netmap_stage(m, object);
            r->proto_seen = 0;
            memset(r->proto, 0, sizeof r->proto);
        }
        return push(
            p, (struct nm_frame){.target = object, .schema = f->schema, .kind = NETMAP_T_LIST});
    }
    if (f->type == NETMAP_T_OBJECT) {
        if (t != JSON_OBJ)
            return -1;
        nm_off off = netmap_alloc(m, netmap_layouts[f->schema].size);
        if (!off)
            return -1;
        *(nm_off *)((uint8_t *)netmap_stage(m, object) + f->offset) = off;
        return push(p,
                    (struct nm_frame){.object = off, .schema = f->schema, .kind = NETMAP_T_OBJECT});
    }
    if (f->type == NETMAP_T_LIST || f->type == NETMAP_T_MAP) {
        if (t != (f->type == NETMAP_T_LIST ? JSON_ARR : JSON_OBJ))
            return -1;
        if (f->schema == NETMAP_S_FILTER_RULE || f->schema == NETMAP_S_FILTER_GROUP)
            p->filter_update = 1;
        nm_off target = object + f->offset;
        *(struct nm_list *)netmap_stage(m, target) = (struct nm_list){0, 1};
        return push(p, (struct nm_frame){.target = target, .schema = f->schema, .kind = f->type});
    }
    return netmap_scalar(m, object, f, k);
}

/* Fold a token into the FNV hash of the node field being hashed, and store the
 * total on the node when that field ends. Returns 1 on overflow. */
static int hash_token(struct netmap_parse *p, const struct nm_tok *k)
{
    enum json_tok t = k->t;
    if (k->truncated) {
        p->map->error = NETMAP_OVERFLOW;
        return 1;
    }
    struct nm_frame *f = &frames[p->depth - 1];
    uint64_t h = netmap_fnv1a(NETMAP_FNV_OFFSET ^ t, k->s, k->n);
    int end = t == JSON_OBJ_END || t == JSON_ARR_END;
    if (t == JSON_KEY)
        f->hash_key = h;
    else if (t != JSON_OBJ && t != JSON_ARR) {
        if (end) {
            h = f->hash;
            f--;
        } else if (t == JSON_NULL || t == JSON_FALSE || (t == JSON_STR && !k->n) ||
                   (t == JSON_NUM && k->n == 1 && *k->s == '0'))
            h = 0;
        /* Objects sum keyed members; arrays retain order and zero elements. */
        if (h || !f->hash_key)
            f->hash = f->hash_key ? f->hash + (f->hash_key ^ h) * NETMAP_FNV_PRIME
                                  : (f->hash ^ h ^ NETMAP_FNV_OFFSET) * NETMAP_FNV_PRIME;
        if (p->depth == p->hash_depth + end) {
            ((struct nm_node *)netmap_stage(p->map, f->object))->full_hash = f->hash;
            p->hash_depth = 0;
        }
    }
    return 0;
}
/* Every node field feeds the node's full_hash, starting with its key, except those Go
 * patchifies (the NETMAP_S_PATCH schema's) and these, which it ignores after upgradeNode. */
static void hash_node_key(struct netmap_parse *p, struct nm_frame *frame, const char *s, size_t n)
{
    static const char *const skip[] = {
        "KeySignature",    "DERP",         "Capabilities",         "DataPlaneAuditLogID",
        "StableTailnetID", "ComputedName", "ComputedNameWithHost", "AllowedIPs"};
    if (frame->field && netmap_schema_patchable(frame->field))
        return;
    for (unsigned i = 0; i < sizeof skip / sizeof skip[0]; i++)
        if (strlen(skip[i]) == n && !memcmp(skip[i], s, n))
            return;
    p->hash_depth = p->depth;
    frame->hash_key = netmap_fnv1a(NETMAP_FNV_OFFSET ^ JSON_KEY, s, n);
}
static int key(struct netmap_parse *p, struct nm_frame *frame, const struct nm_tok *k)
{
    struct netmap *m = p->map;
    if (frame->kind == NETMAP_T_MAP) {
        if (k->truncated) {
            m->error = NETMAP_OVERFLOW;
            return 1;
        }
        frame->key = netmap_copy_string(m, k->s, k->n);
        return !!m->error;
    }
    frame->field = k->truncated ? NULL : lookup(frame->schema, k->s, k->n);
    if (UTS_HAS_C2N && UTS_HAS_DEBUG && frame->field && frame->field->type == NETMAP_T_BLOB)
        netmap_ping_scratch(m);
    if (frame->schema == NETMAP_S_NODE)
        hash_node_key(p, frame, k->s, k->n);
    return !!m->error;
}
/* The numbers in IPProto, or the legacy SrcBits that make a rule invalid. */
static int filter_number(struct netmap *m, struct nm_frame *frame, const struct nm_tok *k)
{
    int64_t num;
    if (k->t != JSON_NUM || json_parse_i64(k->s, k->n, &num))
        return 1;
    struct nm_filter_rule *r = netmap_stage(m, frame->target);
    if (frame->schema == NETMAP_S_FILTER_BITS)
        r->has_src_bits = 1;
    else {
        r->proto_seen = 1;
        if (num >= 0 && num <= 255)
            bitset_set(r->proto, (size_t)num);
    }
    return 0;
}
/* Allocate and link the next list element or map entry, then parse its value. */
static int item(struct netmap_parse *p, struct nm_frame *frame, const struct nm_tok *k)
{
    struct netmap *m = p->map;
    enum nm_schema schema = frame->schema;
    if (k->t == JSON_NULL && schema == NETMAP_S_REGION)
        return 0; /* Upstream drops nil regions. */
    nm_off off = netmap_alloc(m, netmap_layouts[schema].size);
    if (!off)
        return 1;
    append(m, frame, off);
    if (schema == NETMAP_S_FILTER_SRC || schema == NETMAP_S_FILTER_DST)
        ((struct nm_filter_addr *)netmap_stage(m, off))->family = NETMAP_FILTER_NONE;
    if (frame->kind == NETMAP_T_MAP) {
        const char *map_key = netmap_stage(m, frame->key.off);
        if (schema == NETMAP_S_FILTER_GROUP)
            ((struct nm_filter_group *)netmap_stage(m, off))->name = frame->key;
        else if (schema == NETMAP_S_ROUTE)
            ((struct nm_route *)netmap_stage(m, off))->domain = frame->key;
        else {
            int64_t id;
            if (json_parse_i64(map_key, frame->key.len, &id))
                return 1;
            if (schema == NETMAP_S_REGION)
                ((struct nm_region *)netmap_stage(m, off))->map_id = id;
            else
                ((struct nm_change *)netmap_stage(m, off))->id = id;
        }
    }
    if (schema == NETMAP_S_FILTER_GROUP)
        return value(p, off, &netmap_layouts[NETMAP_S_FILTER_GROUP].fields[NETMAP_ENTRY_VALUE], k);
    if (schema == NETMAP_S_ROUTE)
        return value(p, off, &netmap_layouts[NETMAP_S_ROUTE].fields[NETMAP_ENTRY_VALUE], k);
    if (schema == NETMAP_S_CHANGE)
        return netmap_scalar(m, off, &netmap_layouts[NETMAP_S_CHANGE].fields[NETMAP_ENTRY_VALUE],
                             k);
    if (schema == NETMAP_S_ID_ITEM)
        return netmap_scalar(m, off, &netmap_layouts[NETMAP_S_CHANGE].fields[NETMAP_ENTRY_KEY], k);
    if (netmap_layouts[schema].scalar)
        return netmap_scalar(m, off, &netmap_layouts[schema].fields[0], k);
    if (k->t != JSON_OBJ)
        return 1;
    return push(p, (struct nm_frame){.object = off, .schema = schema, .kind = NETMAP_T_OBJECT});
}
int netmap_parse_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct netmap_parse *p = ctx;
    struct netmap *m = p->map;
    const struct nm_tok k = {t, s, n, truncated};
    if (netmap_rule_capture_token(p, &k))
        return 1;
    if (netmap_metadata_token(p, &k))
        return 1;
    if (p->hash_depth && hash_token(p, &k))
        return 1;
    if (!p->depth) {
        if (t != JSON_OBJ)
            return 1;
        nm_off off = netmap_alloc(m, sizeof(struct nm_response));
        if (!off)
            return 1;
        p->root = off;
        return push(
            p,
            (struct nm_frame){.object = off, .schema = NETMAP_S_RESPONSE, .kind = NETMAP_T_OBJECT});
    }
    struct nm_frame *frame = &frames[p->depth - 1];
    if (t == JSON_OBJ_END || t == JSON_ARR_END) {
        if (frame->kind == NETMAP_T_LIST && frame->schema == NETMAP_S_PREFIX_ITEM) {
            struct nm_list *list = netmap_stage(m, frame->target);
            list->off = netmap_intern_staged_prefixes(m, list->off);
        }
        if (frame->schema == NETMAP_S_DERPNODE && frame->kind == NETMAP_T_OBJECT) {
            enum {
                STUN_PORT_DEFAULT = 3478
            };
            struct nm_derp_node *node = netmap_stage(m, frame->object);
            if (node->stun_port >= 0 && node->stun_port <= UINT16_MAX)
                node->stun_target_port =
                    node->stun_port ? (uint16_t)node->stun_port : STUN_PORT_DEFAULT;
            node->stun_debug_port =
                node->stun_target_port ? node->stun_target_port : STUN_PORT_DEFAULT;
        }
        p->depth--;
        return 0;
    }
    if (frame->kind == NETMAP_T_DNS_CAPS && t == JSON_KEY) {
        /* Retain only the DNS switches; capability values stay deferred. */
        static const struct {
            const char *name;
            uint8_t bit;
        } caps[] = {{"dns-subdomain-resolve", NETMAP_DNS_SUBDOMAIN},
                    {"magicdns-aaaa", NETMAP_DNS_AAAA}};
        for (unsigned i = 0; i < sizeof caps / sizeof caps[0]; i++)
            if (!truncated && strlen(caps[i].name) == n && !memcmp(caps[i].name, s, n))
                *(uint8_t *)netmap_stage(m, frame->object) |= caps[i].bit;
        return 0;
    }
    if (frame->schema == NETMAP_S_SKIP) {
        if (t == JSON_OBJ || t == JSON_ARR)
            return push(p, (struct nm_frame){0});
        return 0;
    }
    if (t == JSON_KEY)
        return key(p, frame, &k);
    if (frame->schema == NETMAP_S_FILTER_PROTO || frame->schema == NETMAP_S_FILTER_BITS)
        return filter_number(m, frame, &k);
    int rc;
    if (frame->kind == NETMAP_T_LIST || frame->kind == NETMAP_T_MAP)
        rc = item(p, frame, &k);
    else if (frame->field)
        rc = value(p, frame->object, frame->field, &k);
    else {
        if (t == JSON_OBJ || t == JSON_ARR)
            return push(p, (struct nm_frame){0});
        rc = 0;
    }
    return rc != 0 || m->error;
}

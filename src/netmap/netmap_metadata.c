/* Preserve the Node members LocalAPI writes verbatim, and CapMap, without
 * retaining entire MapResponses; and the control client's legacy self
 * Capabilities -> CapMap upgrade.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_metadata.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "crypto/crypto.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What happens to the tokens of the member being read. */
enum {
    MEMBER_SKIP,
    MEMBER_KEEP,
    MEMBER_CAPMAP
};
/* One parse runs at a time, so every netmap shares this scratch. capmap writes
 * CapMap's value into buf after the members kept so far; the next member
 * overwrites it once it is copied out. */
static struct {
    struct json_w w, capmap;
    char buf[NETMAP_METADATA_MAX];
} metadata;

const char *const netmap_metadata_keys[NM_META_COUNT] = {
#define NM_META_NAME(id, name) name,
    NETMAP_META_KEYS(NM_META_NAME)
#undef NM_META_NAME
};

const char *netmap_metadata_member(const char *text, size_t n, enum nm_meta k, size_t *len)
{
    const char *v = json_value_member(text, n, netmap_metadata_keys[k], len);
    return v && !json_value_is_null(v, *len) ? v : NULL;
}
const char *netmap_metadata(const struct netmap *m, const struct nm_node *node, enum nm_meta k,
                            size_t *len)
{
    return netmap_metadata_member(netmap_string(m, node->metadata), node->metadata.len, k, len);
}

/* DisplayMessages is a patch by message ID. A null value deletes a message,
 * and "*":null clears the previous set before applying the patch. */
static const char *display_member(const char *obj, size_t n, const char *name, size_t *len)
{
    char key[JSON_KEY_MAX];
    size_t cursor = 0;
    const char *value;
    while ((value = json_value_next(obj, n, &cursor, key, sizeof key, len)))
        if (!strcmp(key, name))
            return value;
    return NULL;
}

static void display_members(struct json_w *w, const char *obj, size_t n, const char *patch,
                            size_t patch_len)
{
    char key[JSON_KEY_MAX];
    const char *value;
    size_t cursor = 0, len, ignored;
    while ((value = json_value_next(obj, n, &cursor, key, sizeof key, &len))) {
        if (!strcmp(key, "*") || value[0] != '{' ||
            (patch && display_member(patch, patch_len, key, &ignored)))
            continue;
        json_key(w, key);
        json_raw(w, value, len);
    }
}

struct nm_str netmap_display_messages_apply(struct netmap *m, struct nm_str patch)
{
    const char *changes = netmap_stage(m, patch.off);
    struct nm_str old = m->new_session ? (struct nm_str){0} : netmap_state(m)->display_messages;
    if (json_value_is_null(changes, patch.len))
        return netmap_copy_string(m, netmap_string(m, old), old.len);
    if (*changes != '{') {
        m->error = NETMAP_INVALID;
        return (struct nm_str){0};
    }
    size_t len;
    const char *reset = display_member(changes, patch.len, "*", &len);
    struct json_w w;
    json_w_init(&w, metadata.buf, sizeof metadata.buf);
    json_obj(&w);
    if (old.len && (!reset || !json_value_is_null(reset, len)))
        display_members(&w, netmap_string(m, old), old.len, changes, patch.len);
    display_members(&w, changes, patch.len, NULL, 0);
    json_obj_end(&w);
    if (w.overflow)
        return netmap_copy_string(m, netmap_string(m, old), old.len);
    return w.len == 2 ? (struct nm_str){0} : netmap_copy_string(m, w.buf, w.len);
}

struct nm_str netmap_legacy_health(struct netmap *m, struct nm_text_list list)
{
    if (!list.first.off)
        return (struct nm_str){0};
    static const char prefix[] = "The coordination server is reporting a health issue: ";
    char text[sizeof prefix + NETMAP_TOKEN_MAX], key[sizeof "health-" + 64] = "health-";
    struct json_w w;
    json_w_init(&w, metadata.buf, sizeof metadata.buf);
    memcpy(text, prefix, sizeof prefix - 1);
    json_obj(&w);
    for (struct nm_text_ref ref = list.first; ref.off && !w.overflow;) {
        const struct nm_text *msg = netmap_stage_at(m, ref);
        ref = msg->next;
        const char *s = netmap_stage(m, msg->value.off);
        uint8_t hash[32];
        crypto_sha256(hash, s, msg->value.len);
        hex_encode(key + sizeof "health-" - 1, hash, sizeof hash);
        size_t ignored;
        if (json_value_member(w.buf, w.len, key, &ignored))
            continue;
        memcpy(text + sizeof prefix - 1, s, msg->value.len);
        json_key(&w, key);
        json_obj(&w);
        json_key_str(&w, "Title", "Coordination server reports an issue");
        json_key(&w, "Text");
        json_str(&w, text, sizeof prefix - 1 + msg->value.len);
        json_key_str(&w, "Severity", "medium");
        json_obj_end(&w);
    }
    json_obj_end(&w);
    return w.overflow ? (struct nm_str){0} : netmap_copy_string(m, w.buf, w.len);
}
static int key_is(const struct nm_tok *k, const char *name)
{
    return strlen(name) == k->n && !memcmp(name, k->s, k->n);
}

static int member_use(const struct nm_tok *k)
{
    if (key_is(k, "CapMap"))
        return MEMBER_CAPMAP;
    for (unsigned i = 0; i < NM_META_COUNT; i++)
        if (key_is(k, netmap_metadata_keys[i]))
            return MEMBER_KEEP;
    return MEMBER_SKIP;
}

void netmap_metadata_begin(struct netmap_parse *p, nm_off node)
{
    p->metadata_depth = p->depth;
    p->metadata_node = node;
    p->metadata_keep = MEMBER_SKIP;
    p->metadata_raw = 0;
    json_w_init(&metadata.w, metadata.buf, sizeof metadata.buf);
    json_obj(&metadata.w);
}

void netmap_metadata_raw(struct netmap_parse *p, nm_off target, const struct nm_tok *k, size_t cap)
{
    p->metadata_node = target;
    p->metadata_raw = 1;
    p->metadata_depth = p->depth + 1;
    struct json_w *w = &metadata.w;
    json_w_init(w, metadata.buf, cap);
    json_w_token(w, k->t, k->s, k->n);
    if (k->truncated)
        w->overflow = 1;
    if (k->t != JSON_OBJ && k->t != JSON_ARR) {
        *(struct nm_str *)netmap_stage(p->map, target) =
            w->overflow ? (struct nm_str){0} : netmap_copy_string(p->map, w->buf, w->len);
        p->metadata_depth = 0;
    }
}

static int raw_token(struct netmap_parse *p, const struct nm_tok *k)
{
    struct netmap *m = p->map;
    struct json_w *w = &metadata.w;
    if (k->truncated)
        w->overflow = 1;
    else
        json_w_token(w, k->t, k->s, k->n);
    if ((k->t == JSON_OBJ_END || k->t == JSON_ARR_END) && p->depth == p->metadata_depth) {
        *(struct nm_str *)netmap_stage(m, p->metadata_node) =
            w->overflow ? (struct nm_str){0} : netmap_copy_string(m, w->buf, w->len);
        p->metadata_depth = 0;
    }
    return m->error != 0;
}

/* CapMap's value is complete: keep a non-empty object as the node's capmap. */
static void capmap_end(struct netmap_parse *p)
{
    const struct json_w *c = &metadata.capmap;
    struct nm_node *node = netmap_stage(p->map, p->metadata_node);
    if (c->overflow)
        node->capmap = (struct nm_str){0};
    else if (c->len > 2 && *c->buf == '{')
        node->capmap = netmap_copy_string(p->map, c->buf, c->len);
}

int netmap_metadata_token(struct netmap_parse *p, const struct nm_tok *k)
{
    if (!p->metadata_depth)
        return 0;
    if (p->metadata_raw)
        return raw_token(p, k);
    struct netmap *m = p->map;
    struct json_w *w = &metadata.w;
    int member_end = p->depth == p->metadata_depth && (k->t == JSON_KEY || k->t == JSON_OBJ_END);
    if (member_end && p->metadata_keep == MEMBER_CAPMAP)
        capmap_end(p);
    if (member_end && k->t == JSON_OBJ_END) {
        json_obj_end(w);
        if (!w->overflow)
            ((struct nm_node *)netmap_stage(m, p->metadata_node))->metadata =
                netmap_copy_string(m, w->buf, w->len);
        p->metadata_depth = 0;
    } else {
        if (member_end)
            p->metadata_keep = (uint8_t)member_use(k);
        if (p->metadata_keep == MEMBER_CAPMAP && member_end)
            json_w_init(&metadata.capmap, w->buf + w->len, w->cap - w->len);
        else if (p->metadata_keep) {
            w = p->metadata_keep == MEMBER_CAPMAP ? &metadata.capmap : w;
            if (k->truncated) {
                w->overflow = 1;
                /* The discarded member cannot contribute a complete node hash. */
                p->hash_depth = 0;
            } else
                json_w_token(w, k->t, k->s, k->n);
        }
    }
    return m->error != 0;
}

int netmap_metadata_patch_signature(struct netmap *m, struct nm_node *node,
                                    const struct nm_node *patch)
{
    size_t len;
    const char *sig = netmap_metadata_member(netmap_stage(m, patch->metadata.off),
                                             patch->metadata.len, NM_META_KEY_SIGNATURE, &len);
    if (!sig)
        return 0;
    struct json_w *w = &metadata.w;
    json_w_init(w, metadata.buf, sizeof metadata.buf);
    json_obj(w);
    size_t cursor = 0, n;
    char key[JSON_KEY_MAX];
    const char *v;
    while ((v = json_value_next(netmap_stage(m, node->metadata.off), node->metadata.len, &cursor,
                                key, sizeof key, &n)))
        if (strcmp(key, netmap_metadata_keys[NM_META_KEY_SIGNATURE]) != 0) {
            json_key(w, key);
            json_raw(w, v, n);
        }
    if (len > 2) {
        json_key(w, netmap_metadata_keys[NM_META_KEY_SIGNATURE]);
        json_raw(w, sig, len);
    }
    json_obj_end(w);
    if (w->overflow)
        node->metadata = (struct nm_str){0};
    else
        node->metadata = netmap_copy_string(m, w->buf, w->len);
    return 1;
}

void netmap_metadata_legacy_caps(struct netmap *m, struct nm_node *node)
{
    size_t n;
    const char *legacy = netmap_metadata_member(netmap_stage(m, node->metadata.off),
                                                node->metadata.len, NM_META_CAPABILITIES, &n);
    if (!legacy || n <= 2)
        return;
    const char *caps = netmap_stage(m, node->capmap.off);
    struct json_w *w = &metadata.w;
    json_w_init(w, metadata.buf, sizeof metadata.buf);
    json_obj(w);
    char after[JSON_KEY_MAX] = "";
    for (;;) {
        char name[JSON_KEY_MAX], best[JSON_KEY_MAX] = "";
        size_t cursor = 0, len, best_len = 0;
        const char *value;
        const char *best_value =
            json_value_next_key(caps, node->capmap.len, after, best, sizeof best, &best_len);
        while ((value = json_value_item(legacy, n, &cursor, &len)))
            if (!json_value_string(value, len, name, sizeof name) && strcmp(name, after) > 0 &&
                (!best_value || strcmp(name, best) < 0)) {
                fmt_copy(best, sizeof best, name);
                best_value = "null";
                best_len = sizeof "null" - 1;
            }
        if (!best_value)
            break;
        json_key(w, best);
        json_raw(w, best_value, best_len);
        fmt_copy(after, sizeof after, best);
    }
    json_obj_end(w);
    if (w->overflow)
        node->capmap = (struct nm_str){0};
    else
        node->capmap = netmap_copy_string(m, w->buf, w->len);
}

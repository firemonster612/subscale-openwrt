/* JSON forms of tka values as encoding/json writes the reference's Go structs: map keys
 * sorted, strings HTML-escaped, nil slices and maps as null. tka.NodeKeySignature and
 * ipnstate.TKAKey for LocalAPI's lock status, tka.AUM for the log's fallback stanza, and
 * feature/tailnetlock/tslockjsonv1's LogMessage for `lock log --json` and c2n. Ported from
 * Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka_json.h"
#include "base/base32.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum tka_json_form {
    TKA_JSON_GO,
    TKA_JSON_V1
};

enum {
    HEX_MAX = 64 /* bytes of a key or value printed as hex; longer ones never verify */
};

const char *tka_aum_kind_name(unsigned kind, char out[16])
{
    static const char *const names[] = {"invalid", "add-key",    "remove-key",
                                        "no-op",   "update-key", "checkpoint"};
    if (kind < sizeof names / sizeof *names)
        return names[kind];
    fmt(out, 16, "AUM?<%u>", kind);
    return out;
}

const char *tka_key_kind_name(unsigned kind, char out[16])
{
    if (kind > TKA_KEY_25519) {
        fmt(out, 16, "Key?<%u>", kind);
        return out;
    }
    return kind ? "25519" : "invalid";
}

static void put_key_kind(struct json_w *w, unsigned kind)
{
    char text[16];
    const char *name = tka_key_kind_name(kind, text);
    json_str(w, name, strlen(name));
}

/* []byte: null when nil. */
static void put_bytes(struct json_w *w, const uint8_t *base, struct tka_span s)
{
    if (s.nil)
        json_null(w);
    else
        json_base64(w, base + s.off, s.len, JSON_BASE64_STD);
}

/* fmt's %x of p, after prefix. */
static void put_hex(struct json_w *w, const char *prefix, const uint8_t *p, size_t n)
{
    char text[8 + 2 * HEX_MAX + 1];
    size_t at = fmt_copy(text, sizeof text, prefix);
    hex_encode(text + at, p, n < HEX_MAX ? n : HEX_MAX);
    json_str(w, text, strlen(text));
}

static int key_less(const uint8_t *p, struct tka_span a, struct tka_span b)
{
    int c = memcmp(p + a.off, p + b.off, a.len < b.len ? a.len : b.len);
    return c < 0 || (c == 0 && a.len < b.len);
}

/* The entry of the canonical map[string]string map[0..n) whose key follows after (NULL:
 * the first) in Go's byte order, which encoding/json and fmt sort map keys by; 0 at the
 * end. Spans are relative to map. */
static int meta_next(const uint8_t *map, size_t n, const struct tka_span *after,
                     struct tka_span *key, struct tka_span *val)
{
    struct cbor_r r = {map, n, 0};
    uint8_t major;
    uint64_t pairs;
    int found = 0;
    if (tka_cbor_head(&r, &major, &pairs))
        return 0;
    for (uint64_t i = 0; i < pairs; i++) {
        struct tka_span k = tka_span_at(&r), v = tka_span_at(&r);
        if ((!after || key_less(map, *after, k)) && (!found || key_less(map, k, *key))) {
            *key = k;
            *val = v;
            found = 1;
        }
    }
    return found;
}

/* A key's metadata as a span of its arena; a key without any has nil metadata. */
static struct tka_span key_meta(const struct tka_key *k)
{
    return (struct tka_span){k->meta_off, k->meta_len, !k->meta_len};
}

/* A map[string]string, the span meta of base: null when nil, else its entries in key order. */
static void put_meta(struct json_w *w, const uint8_t *base, struct tka_span meta)
{
    struct tka_span key, val, prev;
    if (meta.nil) {
        json_null(w);
        return;
    }
    const uint8_t *map = base + meta.off;
    size_t n = meta.len;
    json_obj(w);
    for (const struct tka_span *after = NULL; meta_next(map, n, after, &key, &val); after = &prev) {
        char name[TKA_META_ARENA + 1];
        size_t len = key.len < TKA_META_ARENA ? key.len : TKA_META_ARENA;
        memcpy(name, map + key.off, len);
        name[len] = 0;
        json_key(w, name);
        json_str(w, (const char *)map + val.off, val.len);
        prev = key;
    }
    json_obj_end(w);
}

/* tka.Key {Kind, Votes, Public, Meta} as Go writes it, with Meta at meta + k->meta_off, or
 * tslockjsonv1.Key (v1) with the kind's name, the public key as tlpub hex and Meta only
 * when set. */
static void put_key_fields(struct json_w *w, const struct tka_key *k, const uint8_t *meta,
                           enum tka_json_form form)
{
    json_obj(w);
    json_key(w, "Kind");
    if (form == TKA_JSON_V1)
        put_key_kind(w, k->kind);
    else
        json_u64(w, k->kind);
    json_key_u64(w, "Votes", k->votes);
    json_key(w, "Public");
    if (form == TKA_JSON_V1)
        put_hex(w, "tlpub:", k->pub, k->pub_len);
    else
        json_base64(w, k->pub, k->pub_len, JSON_BASE64_STD);
    if (form == TKA_JSON_GO || k->meta_len) {
        json_key(w, "Meta");
        put_meta(w, meta, key_meta(k));
    }
    json_obj_end(w);
}

/* The same of a canonical key map at p[0..n). */
static void put_key(struct json_w *w, const uint8_t *p, size_t n, enum tka_json_form form)
{
    struct tka_key k;
    if (tka_key_parse(p, n, &k))
        json_null(w);
    else
        put_key_fields(w, &k, p, form);
}

void tka_key_json(struct json_w *w, const struct tka_key *k, const uint8_t *meta)
{
    put_key_fields(w, k, meta, TKA_JSON_GO);
}

/* tslockjsonv1 builds slices by appending, so it writes empty arrays as null. */
static int begin_array(struct json_w *w, const uint8_t *p, struct tka_span s,
                       enum tka_json_form form, struct cbor_r *r, uint64_t *count)
{
    *r = (struct cbor_r){p + s.off, s.len, 0};
    *count = 0;
    uint8_t major;
    if (!s.nil && tka_cbor_head(r, &major, count))
        *count = 0;
    if (s.nil || (form == TKA_JSON_V1 && !*count)) {
        json_null(w);
        return 0;
    }
    json_arr(w);
    return 1;
}

static void put_disablement_values(struct json_w *w, const uint8_t *p, struct tka_span s,
                                   enum tka_json_form form)
{
    struct cbor_r r;
    uint64_t count;
    if (!begin_array(w, p, s, form, &r, &count))
        return;
    for (uint64_t i = 0; i < count && !w->overflow; i++) {
        struct tka_span v = tka_span_at(&r);
        if (form == TKA_JSON_V1)
            put_hex(w, "", r.p + v.off, v.len);
        else
            json_base64(w, r.p + v.off, v.len, JSON_BASE64_STD);
    }
    json_arr_end(w);
}

static void put_keys(struct json_w *w, const uint8_t *p, struct tka_span s, enum tka_json_form form)
{
    struct cbor_r r;
    uint64_t count;
    if (!begin_array(w, p, s, form, &r, &count))
        return;
    for (uint64_t i = 0; i < count && !w->overflow; i++) {
        size_t at = r.pos;
        if (tka_cbor_skip(&r, 1))
            break;
        put_key(w, r.p + at, r.pos - at, form);
    }
    json_arr_end(w);
}

/* tka.State at p[0..n), or tslockjsonv1.TKAState, which omits an unset LastAUMHash. */
static void put_state(struct json_w *w, const uint8_t *p, size_t n, enum tka_json_form form)
{
    struct tka_span f[TKA_STATE_CBOR_ID2 + 1];
    struct cbor_r r = {p, n, 0};
    uint8_t major;
    uint64_t pairs, key;
    for (unsigned i = 0; i < sizeof f / sizeof f[0]; i++)
        f[i] = (struct tka_span){0, 0, 1};
    if (!tka_cbor_head(&r, &major, &pairs))
        for (uint64_t i = 0; i < pairs && !tka_next_pair(&r, &key); i++) {
            struct tka_span v = tka_span_at(&r);
            if (key < sizeof f / sizeof f[0])
                f[key] = v;
        }
    json_obj(w);
    if (form == TKA_JSON_GO || !f[TKA_STATE_CBOR_LAST_AUM_HASH].nil) {
        json_key(w, "LastAUMHash");
        char text[TKA_HASH_TEXT];
        if (f[TKA_STATE_CBOR_LAST_AUM_HASH].nil || f[TKA_STATE_CBOR_LAST_AUM_HASH].len != 32)
            json_null(w);
        else {
            struct tka_hash last;
            memcpy(last.b, p + f[TKA_STATE_CBOR_LAST_AUM_HASH].off, sizeof last.b);
            tka_hash_text(text, &last);
            json_str(w, text, strlen(text));
        }
    }
    json_key(w, "DisablementValues");
    put_disablement_values(w, p, f[TKA_STATE_CBOR_DISABLEMENT_VALUES], form);
    json_key(w, "Keys");
    put_keys(w, p, f[TKA_STATE_CBOR_KEYS], form);
    for (unsigned k = TKA_STATE_CBOR_ID1; k <= TKA_STATE_CBOR_ID2; k++) {
        uint64_t id = 0;
        struct cbor_r v = {p + f[k].off, f[k].len, 0};
        if (!f[k].nil && tka_cbor_head(&v, &major, &id))
            id = 0;
        json_key(w, k == TKA_STATE_CBOR_ID1 ? "StateID1" : "StateID2");
        json_u64(w, id);
    }
    json_obj_end(w);
}

/* One level of a NodeKeySignature and the levels it nests. */
static void put_nks(struct json_w *w, const uint8_t *buf, const struct tka_nks_level *lv)
{
    json_obj(w);
    json_key_u64(w, "SigKind", lv->kind);
    json_key(w, "Pubkey");
    put_bytes(w, buf, lv->pub);
    json_key(w, "KeyID");
    put_bytes(w, buf, lv->key_id);
    json_key(w, "Signature");
    put_bytes(w, buf, lv->sig);
    json_key(w, "Nested");
    if (lv->nested)
        put_nks(w, buf, lv + 1);
    else
        json_null(w);
    json_key(w, "WrappingPubkey");
    put_bytes(w, buf, lv->wrap);
    json_obj_end(w);
}

void tka_nks_json(struct json_w *w, const uint8_t *sig, size_t n)
{
    static const struct tka_nks_level zero = {
        .pub = {0, 0, 1}, .key_id = {0, 0, 1}, .sig = {0, 0, 1}, .wrap = {0, 0, 1}};
    struct tka_nks s;
    int parsed = n && !tka_nks_parse(&s, sig, n);
    put_nks(w, parsed ? s.buf : NULL, parsed ? s.lv : &zero);
}

void tka_trusted_keys_json(struct json_w *w, const struct tka_state *s)
{
    json_arr(w);
    for (unsigned i = 0; i < s->nkeys; i++) {
        const struct tka_key *k = &s->keys[i];
        uint8_t pub[32] = {0}; /* key.NLPublicFromEd25519Unsafe */
        char text[6 + 64 + 1];
        memcpy(pub, k->pub, k->pub_len);
        fmt_key(text, "nlpub:", pub);
        json_obj(w);
        json_key(w, "Kind");
        put_key_kind(w, k->kind);
        json_key_str(w, "Key", text);
        json_key(w, "Metadata");
        put_meta(w, s->meta, key_meta(k));
        json_key_u64(w, "Votes", k->votes);
        json_obj_end(w);
    }
    json_arr_end(w);
}

/* The signatures of a: tka.Signature, or tslockjsonv1.Signature with a tlpub key and a
 * URL-alphabet signature. */
static void put_signatures(struct json_w *w, const struct tka_aum *a, enum tka_json_form form)
{
    json_arr(w);
    for (unsigned i = 0; i < a->nsigs; i++) {
        json_obj(w);
        json_key(w, "KeyID");
        if (form == TKA_JSON_V1)
            put_hex(w, "tlpub:", a->raw + a->sig_key[i].off, a->sig_key[i].len);
        else
            put_bytes(w, a->raw, a->sig_key[i]);
        json_key(w, "Signature");
        json_base64(w, a->raw + a->sig[i].off, a->sig[i].len,
                    form == TKA_JSON_V1 ? JSON_BASE64_URL : JSON_BASE64_STD);
        json_obj_end(w);
    }
    json_arr_end(w);
}

void tka_aum_json(struct json_w *w, const struct tka_aum *a)
{
    json_obj(w);
    json_key_u64(w, "MessageKind", a->kind);
    json_key(w, "PrevAUMHash");
    put_bytes(w, a->raw, a->prev);
    json_key(w, "Key");
    if (a->key.nil)
        json_null(w);
    else
        put_key(w, a->raw + a->key.off, a->key.len, TKA_JSON_GO);
    json_key(w, "KeyID");
    put_bytes(w, a->raw, a->key_id);
    json_key(w, "State");
    if (a->state.nil)
        json_null(w);
    else
        put_state(w, a->raw + a->state.off, a->state.len, TKA_JSON_GO);
    json_key(w, "Votes");
    if (a->has_votes)
        json_u64(w, a->votes);
    else
        json_null(w);
    json_key(w, "Meta");
    put_meta(w, a->raw, a->meta);
    json_key(w, "Signatures");
    if (a->nsigs)
        put_signatures(w, a, TKA_JSON_GO);
    else
        json_null(w);
    json_obj_end(w);
}

/* tslockjsonv1.AUM: the kind by name and only the fields that are set. */
static void put_aum_v1(struct json_w *w, const struct tka_aum *a)
{
    char kind[16];
    const char *name = tka_aum_kind_name(a->kind, kind);
    json_obj(w);
    json_key_str(w, "MessageKind", name);
    if (a->prev.len) {
        char text[(8 * HEX_MAX + 4) / 5 + 1];
        base32_encode(text, a->raw + a->prev.off, a->prev.len < HEX_MAX ? a->prev.len : HEX_MAX);
        json_key_str(w, "PrevAUMHash", text);
    }
    if (!a->key.nil) {
        json_key(w, "Key");
        put_key(w, a->raw + a->key.off, a->key.len, TKA_JSON_V1);
    }
    if (!a->key_id.nil) {
        json_key(w, "KeyID");
        put_hex(w, "tlpub:", a->raw + a->key_id.off, a->key_id.len);
    }
    if (!a->state.nil) {
        json_key(w, "State");
        put_state(w, a->raw + a->state.off, a->state.len, TKA_JSON_V1);
    }
    if (a->has_votes && a->votes)
        json_key_u64(w, "Votes", a->votes);
    if (!a->meta.nil) {
        json_key(w, "Meta");
        put_meta(w, a->raw, a->meta);
    }
    if (a->nsigs) {
        json_key(w, "Signatures");
        put_signatures(w, a, TKA_JSON_V1);
    }
    json_obj_end(w);
}

void tka_aum_json_v1(struct json_w *w, const struct tka_aum *a)
{
    struct tka_hash hash;
    char text[TKA_HASH_TEXT];
    tka_aum_hash(a, &hash);
    tka_hash_text(text, &hash);
    json_obj(w);
    json_key_str(w, "Hash", text);
    json_key(w, "AUM");
    put_aum_v1(w, a);
    json_key(w, "Raw");
    json_base64(w, a->raw, a->len, JSON_BASE64_URL);
    json_obj_end(w);
}

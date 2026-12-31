/* Authority Update Messages: decoding, hashes and StaticValidate, as tka/aum.go and key.go.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/base32.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_sign.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    REFERENCE_MAX_KEYS = 512 /* the reference's maxKeys, above our TKA_MAX_KEYS */
};

const char *tka_limit_reason(int rc)
{
    static const char *const reason[] = {TKA_LIMIT_KEYS,  TKA_LIMIT_META, TKA_LIMIT_AUM,
                                         TKA_LIMIT_SIGS,  TKA_LIMIT_AUMS, TKA_LIMIT_MEMORY,
                                         TKA_LIMIT_OFFER, TKA_LIMIT_NKS};
    _Static_assert(sizeof reason / sizeof *reason == TKA_ELIMIT_KEYS - TKA_ELIMIT_NKS + 1,
                   "one reason per TKA_ELIMIT_* code");
    return rc <= TKA_ELIMIT_KEYS && rc >= TKA_ELIMIT_NKS ? reason[TKA_ELIMIT_KEYS - rc] : NULL;
}

static const struct cbor_field sig_fields[] = {{TKA_SIG_CBOR_KEY_ID, CBOR_KIND_BYTES, 0, NULL},
                                               {TKA_SIG_CBOR_SIGNATURE, CBOR_KIND_BYTES, 0, NULL}};
static const struct cbor_schema sig_schema = {sig_fields, 2};
static const struct cbor_field key_fields[] = {
    {TKA_KEY_CBOR_KIND, CBOR_KIND_U8, 0, NULL},
    {TKA_KEY_CBOR_VOTES, CBOR_KIND_U64, 0, NULL},
    {TKA_KEY_CBOR_PUBLIC, CBOR_KIND_BYTES, 0, NULL},
    {TKA_KEY_CBOR_META, CBOR_KIND_STRMAP, CBOR_OMITEMPTY, NULL}};
const struct cbor_schema tka_key_schema = {key_fields, 4};
static const struct cbor_field state_fields[] = {
    {TKA_STATE_CBOR_LAST_AUM_HASH, CBOR_KIND_HASH, CBOR_POINTER, NULL},
    {TKA_STATE_CBOR_DISABLEMENT_VALUES, CBOR_KIND_BYTES_ARRAY, 0, NULL},
    {TKA_STATE_CBOR_KEYS, CBOR_KIND_STRUCT_ARRAY, 0, &tka_key_schema},
    {TKA_STATE_CBOR_ID1, CBOR_KIND_U64, CBOR_OMITEMPTY, NULL},
    {TKA_STATE_CBOR_ID2, CBOR_KIND_U64, CBOR_OMITEMPTY, NULL}};
static const struct cbor_schema state_schema = {state_fields, 5};
static const struct cbor_field aum_fields[] = {
    {TKA_AUM_CBOR_MESSAGE_KIND, CBOR_KIND_U8, 0, NULL},
    {TKA_AUM_CBOR_PREV_AUM_HASH, CBOR_KIND_BYTES, 0, NULL},
    {TKA_AUM_CBOR_KEY, CBOR_KIND_STRUCT, CBOR_POINTER | CBOR_OMITEMPTY, &tka_key_schema},
    {TKA_AUM_CBOR_KEY_ID, CBOR_KIND_BYTES, CBOR_OMITEMPTY, NULL},
    {TKA_AUM_CBOR_STATE, CBOR_KIND_STRUCT, CBOR_POINTER | CBOR_OMITEMPTY, &state_schema},
    {TKA_AUM_CBOR_VOTES, CBOR_KIND_U64, CBOR_POINTER | CBOR_OMITEMPTY, NULL},
    {TKA_AUM_CBOR_META, CBOR_KIND_STRMAP, CBOR_OMITEMPTY, NULL},
    {TKA_AUM_CBOR_SIGNATURES, CBOR_KIND_STRUCT_ARRAY, CBOR_OMITEMPTY, &sig_schema}};
const struct cbor_schema tka_aum_schema = {aum_fields, 8};

int tka_next_pair(struct cbor_r *r, uint64_t *key)
{
    uint8_t major;
    return tka_cbor_head(r, &major, key) || major != CBOR_UINT ? TKA_EINVAL : 0;
}

/* A span of a buffer of at most UINT16_MAX bytes, whose offsets and lengths all fit. */
static struct tka_span span16(size_t off, size_t len, uint8_t nil)
{
    return (struct tka_span){(uint16_t)off, (uint16_t)len, nil};
}

struct tka_span tka_span_at(struct cbor_r *r)
{
    uint8_t major;
    uint64_t arg;
    struct cbor_r peek = *r;
    size_t start = r->pos;
    if (r->n > UINT16_MAX)
        return span16(0, 0, 1);
    if (tka_cbor_null(r) || tka_cbor_head(&peek, &major, &arg))
        return span16(start, 0, 1);
    if (major != CBOR_BYTES && major != CBOR_TEXT) {
        (void)tka_cbor_skip(r, 1);
        return span16(start, r->pos - start, 0);
    }
    if (arg > peek.n - peek.pos)
        return span16(start, 0, 1);
    (void)tka_cbor_skip(r, 1);
    return span16(peek.pos, (size_t)arg, 0);
}

/* Reads the canonical Signatures array into views. */
static int signatures(struct tka_aum *a, struct cbor_r *r)
{
    uint8_t major;
    uint64_t count, pairs, key;
    if (tka_cbor_head(r, &major, &count))
        return TKA_EINVAL;
    if (count > TKA_MAX_SIGS)
        return TKA_ELIMIT_SIGS;
    _Static_assert(TKA_MAX_SIGS <= UINT8_MAX, "nsigs holds any count under the bound");
    a->nsigs = (uint8_t)count;
    for (unsigned i = 0; i < count; i++) {
        if (tka_cbor_head(r, &major, &pairs))
            return TKA_EINVAL;
        for (uint64_t j = 0; j < pairs; j++) {
            if (tka_next_pair(r, &key))
                return TKA_EINVAL;
            struct tka_span s = tka_span_at(r);
            if (key == TKA_SIG_CBOR_KEY_ID)
                a->sig_key[i] = s;
            else
                a->sig[i] = s;
        }
    }
    return 0;
}

int tka_aum_views(struct tka_aum *a)
{
    struct cbor_r r = {a->raw, a->len, 0};
    uint8_t major;
    uint64_t pairs, key;
    a->sig_at = a->len;
    a->has_votes = 0;
    a->nsigs = 0;
    a->kind = 0;
    struct tka_span none = {0, 0, 1};
    a->prev = a->key = a->key_id = a->state = a->meta = none;
    if (tka_cbor_head(&r, &major, &pairs))
        return TKA_EINVAL;
    for (uint64_t i = 0; i < pairs; i++) {
        size_t at = r.pos;
        if (tka_next_pair(&r, &key))
            return TKA_EINVAL;
        if (key == TKA_AUM_CBOR_MESSAGE_KIND) {
            uint64_t v;
            if (tka_cbor_head(&r, &major, &v))
                return TKA_EINVAL;
            a->kind = (uint8_t)v; /* a CBOR_KIND_U8 field: canonicalisation refused more */
            continue;
        }
        if (key == TKA_AUM_CBOR_VOTES) {
            if (tka_cbor_null(&r))
                continue;
            if (tka_cbor_head(&r, &major, &a->votes))
                return TKA_EINVAL;
            a->has_votes = 1;
            continue;
        }
        if (key == TKA_AUM_CBOR_SIGNATURES) {
            a->sig_at = (uint16_t)at; /* at most len, which fits: see struct tka_aum */
            int rc = signatures(a, &r);
            if (rc)
                return rc;
            continue;
        }
        struct tka_span s = tka_span_at(&r);
        struct tka_span *slot[] = {[TKA_AUM_CBOR_PREV_AUM_HASH] = &a->prev,
                                   [TKA_AUM_CBOR_KEY] = &a->key,
                                   [TKA_AUM_CBOR_KEY_ID] = &a->key_id,
                                   [TKA_AUM_CBOR_STATE] = &a->state,
                                   [TKA_AUM_CBOR_META] = &a->meta};
        if (key < sizeof slot / sizeof slot[0] && slot[key])
            *slot[key] = s;
    }
    return 0;
}

int tka_aum_load(struct tka_aum *a, const uint8_t *in, size_t n)
{
    struct cbor_w w = {a->raw, sizeof a->raw, 0, 0};
    if (tka_cbor_canonical(in, n, &tka_aum_schema, &w, &a->present))
        return w.overflow ? TKA_ELIMIT_AUM : TKA_EINVAL;
    a->len = (uint16_t)w.len; /* at most sizeof a->raw, which fits: see struct tka_aum */
    return tka_aum_views(a);
}

void tka_aum_hash(const struct tka_aum *a, struct tka_hash *out)
{
    crypto_blake2s(out->b, sizeof out->b, NULL, 0, a->raw, a->len);
}

void tka_aum_sighash(const struct tka_aum *a, uint8_t out[32])
{
    if (a->sig_at == a->len) {
        crypto_blake2s(out, 32, NULL, 0, a->raw, a->len);
        return;
    }
    /* Signatures is the last key: drop it and one from the pair count in the head byte. */
    uint8_t head = (uint8_t)(a->raw[0] - 1);
    crypto_blake2s_ctx ctx;
    crypto_blake2s_init(&ctx, 32, NULL, 0);
    crypto_blake2s_update(&ctx, &head, 1);
    crypto_blake2s_update(&ctx, a->raw + 1, (size_t)a->sig_at - 1);
    crypto_blake2s_final(&ctx, out);
}

int tka_aum_parent(const struct tka_aum *a, struct tka_hash *out)
{
    *out = (struct tka_hash){{0}};
    if (a->prev.nil || !a->prev.len)
        return false;
    memcpy(out->b, a->raw + a->prev.off, a->prev.len < sizeof out->b ? a->prev.len : sizeof out->b);
    return true;
}

uint64_t tka_aum_weight(const struct tka_aum *a, const struct tka_state *s)
{
    uint64_t weight = 0;
    for (unsigned i = 0; i < a->nsigs; i++) {
        const uint8_t *id = a->raw + a->sig_key[i].off;
        int k = tka_state_key(s, id, a->sig_key[i].len), seen = 0;
        for (unsigned j = 0; j < i && !seen; j++)
            seen = a->sig_key[j].len == a->sig_key[i].len &&
                !memcmp(a->raw + a->sig_key[j].off, id, a->sig_key[i].len);
        if (k >= 0 && !seen)
            weight += s->keys[k].votes;
    }
    return weight;
}

int tka_aum_signed_by(const struct tka_aum *a, const struct nl_public *id)
{
    for (unsigned i = 0; i < a->nsigs; i++)
        if (a->sig_key[i].len == 32 && !memcmp(a->raw + a->sig_key[i].off, id->b, 32))
            return 1;
    return 0;
}

/* staticValidateCheckpoint's disablement checks. */
static int check_disablements(const struct tka_genesis *g, const char *pre, char err[TKA_ERR_MAX])
{
    struct tka_span v[TKA_MAX_DISABLEMENT];
    struct cbor_r r = {g->disable, g->disable_len, 0};
    if (!g->ndisable)
        return tka_fail(err, TKA_EINVAL, "%sat least one disablement secret required", pre);
    if (g->ndisable > TKA_MAX_DISABLEMENT)
        return tka_fail(err, TKA_EINVAL, "%stoo many disablement values (%u, max %d)", pre,
                        g->ndisable, TKA_MAX_DISABLEMENT);
    for (unsigned i = 0; i < g->ndisable; i++)
        v[i] = tka_span_at(&r);
    for (unsigned i = 0; i < g->ndisable; i++) {
        if (v[i].len != 32)
            return tka_fail(err, TKA_EINVAL, "%sdisablement[%u]: invalid length (got %u, want 32)",
                            pre, i, v[i].len);
        for (unsigned j = 0; j < g->ndisable; j++)
            if (j != i && v[j].len == 32 && !memcmp(r.p + v[i].off, r.p + v[j].off, 32))
                return tka_fail(err, TKA_EINVAL, "%sdisablement[%u]: duplicates disablement[%u]",
                                pre, i, j);
    }
    return 0;
}

/* Key i of keys whose encodings start at start[], parsed into k. */
static void key_at(const struct tka_genesis *g, const uint16_t *start, unsigned i,
                   struct tka_key *k)
{
    tka_key_parse(g->keys + start[i], (size_t)(start[i + 1] - start[i]), k);
}

/* staticValidateCheckpoint's key checks; past TKA_MAX_KEYS keys, our limit. */
static int check_keys(const struct tka_genesis *g, const char *pre, char err[TKA_ERR_MAX])
{
    uint16_t start[TKA_MAX_KEYS + 1];
    struct cbor_r r = {g->keys, g->keys_len, 0};
    struct tka_key k, other;
    char why[64];
    if (!g->nkeys)
        return tka_fail(err, TKA_EINVAL, "%sat least one key is required", pre);
    if (g->nkeys > REFERENCE_MAX_KEYS)
        return tka_fail(err, TKA_EINVAL, "%stoo many keys (%u, max %d)", pre, g->nkeys,
                        REFERENCE_MAX_KEYS);
    if (g->nkeys > TKA_MAX_KEYS) {
        return tka_fail(err, TKA_ELIMIT_KEYS, TKA_LIMIT_TEXT(TKA_LIMIT_KEYS));
    }
    for (unsigned i = 0; i < g->nkeys; i++) {
        start[i] = (uint16_t)r.pos;
        if (tka_cbor_skip(&r, 1) || tka_key_parse(r.p + start[i], r.pos - start[i], &k))
            return tka_fail(err, TKA_EINVAL, "%skey[%u]: invalid key", pre, i);
        if (tka_key_problem(&k, r.p + start[i], why))
            return tka_fail(err, TKA_EINVAL, "%skey[%u]: %s", pre, i, why);
    }
    start[g->nkeys] = (uint16_t)r.pos;
    for (unsigned i = 0; i < g->nkeys; i++) {
        key_at(g, start, i, &k);
        for (unsigned j = 0; j < g->nkeys; j++) {
            key_at(g, start, j, &other);
            if (j != i && k.pub_len == other.pub_len && !memcmp(k.pub, other.pub, k.pub_len))
                return tka_fail(err, TKA_EINVAL, "%skey[%u]: duplicates key[%u]", pre, i, j);
        }
    }
    return 0;
}

int tka_checkpoint_valid(const struct tka_genesis *g, const char *pre, char err[TKA_ERR_MAX])
{
    int rc = check_disablements(g, pre, err);
    return rc ? rc : check_keys(g, pre, err);
}

/* A checkpoint's State, decoded by the two functions below and never handed out. */
static struct tka_state checkpoint_scratch;

/* Decodes a checkpoint's State into checkpoint_scratch: 0, the decoding error, or TKA_EINVAL
 * when it has a LastAUMHash. */
static int decode_checkpoint(const struct tka_aum *a)
{
    int rc = tka_aum_state(a, &checkpoint_scratch);
    if (rc)
        return rc;
    return checkpoint_scratch.has_last ? TKA_EINVAL : 0;
}

int tka_checkpoint_trusts(const struct tka_aum *a, const struct nl_public *id, bool *trusted)
{
    int rc = decode_checkpoint(a);
    *trusted = !rc && tka_state_key(&checkpoint_scratch, id->b, sizeof id->b) >= 0;
    return rc;
}

/* The DisablementValues and Keys of a checkpoint's State, as tka_checkpoint_valid takes them. */
static int checkpoint_lists(const struct tka_aum *a, struct tka_genesis *g)
{
    struct cbor_r r = {a->raw + a->state.off, a->state.len, 0};
    uint8_t major;
    uint64_t pairs, key, count;
    if (tka_cbor_head(&r, &major, &pairs))
        return TKA_EINVAL;
    for (uint64_t i = 0; i < pairs; i++) {
        if (tka_next_pair(&r, &key))
            return TKA_EINVAL;
        if (key != TKA_STATE_CBOR_DISABLEMENT_VALUES && key != TKA_STATE_CBOR_KEYS) {
            if (tka_cbor_skip(&r, 1))
                return TKA_EINVAL;
            continue;
        }
        if (tka_cbor_null(&r))
            continue;
        if (tka_cbor_head(&r, &major, &count))
            return TKA_EINVAL;
        size_t at = r.pos;
        for (uint64_t k = 0; k < count; k++)
            if (tka_cbor_skip(&r, 1))
                return TKA_EINVAL;
        if (key == TKA_STATE_CBOR_DISABLEMENT_VALUES) {
            g->disable = r.p + at;
            g->disable_len = r.pos - at;
            g->ndisable = (unsigned)count;
        } else {
            g->keys = r.p + at;
            g->keys_len = r.pos - at;
            g->nkeys = (unsigned)count;
        }
    }
    return 0;
}

/* State.staticValidateCheckpoint: our bounds first, as decoding meets them. */
static int validate_checkpoint(const struct tka_aum *a)
{
    struct tka_genesis g = {0};
    char err[TKA_ERR_MAX];
    int rc = decode_checkpoint(a);
    if (rc)
        return rc;
    if (checkpoint_lists(a, &g))
        return TKA_EINVAL;
    return tka_checkpoint_valid(&g, "", err);
}

/* StaticValidate's rules for each kind: the fields it needs, then those it may not hold. */
static int kind_fields_valid(const struct tka_aum *a)
{
    uint32_t has = a->present, never;
    switch (a->kind) {
    case TKA_AUM_ADD_KEY:
        if (!(has & TKA_AUM_HAS_KEY))
            return TKA_EINVAL;
        never = TKA_AUM_HAS_KEY_ID | TKA_AUM_HAS_STATE | TKA_AUM_HAS_VOTES | TKA_AUM_HAS_META;
        break;
    case TKA_AUM_REMOVE_KEY:
        if (!a->key_id.len)
            return TKA_EINVAL;
        never = TKA_AUM_HAS_KEY | TKA_AUM_HAS_STATE | TKA_AUM_HAS_VOTES | TKA_AUM_HAS_META;
        break;
    case TKA_AUM_UPDATE_KEY:
        if (!a->key_id.len || !(has & (TKA_AUM_HAS_META | TKA_AUM_HAS_VOTES)))
            return TKA_EINVAL;
        never = TKA_AUM_HAS_KEY | TKA_AUM_HAS_STATE;
        break;
    case TKA_AUM_CHECKPOINT:
        if (!(has & TKA_AUM_HAS_STATE))
            return TKA_EINVAL;
        never = TKA_AUM_HAS_KEY_ID | TKA_AUM_HAS_KEY | TKA_AUM_HAS_VOTES | TKA_AUM_HAS_META;
        break;
    default:
        return 0; /* unknown kinds are a future feature old clients ignore */
    }
    return has & never ? TKA_EINVAL : 0;
}

int tka_aum_validate(const struct tka_aum *a)
{
    uint32_t has = a->present;
    struct tka_key k;
    if ((has & TKA_AUM_HAS_KEY) &&
        (tka_key_parse(a->raw + a->key.off, a->key.len, &k) ||
         tka_key_valid(&k, a->raw + a->key.off)))
        return TKA_EINVAL;
    if (!a->prev.nil && !a->prev.len)
        return TKA_EINVAL; /* an absent parent must be nil */
    for (unsigned i = 0; i < a->nsigs; i++)
        if (a->sig_key[i].len != 32 || a->sig[i].len != 64)
            return TKA_EINVAL;
    int rc = has & TKA_AUM_HAS_STATE ? validate_checkpoint(a) : 0;
    return rc ? rc : kind_fields_valid(a);
}

void tka_hash_text(char out[TKA_HASH_TEXT], const struct tka_hash *hash)
{
    base32_encode(out, hash->b, sizeof hash->b);
}
int tka_hash_parse(struct tka_hash *out, const char *s, size_t n)
{
    size_t len;
    return n == TKA_HASH_TEXT - 1 && !base32_decode(out->b, sizeof out->b, s, n, &len) &&
            len == sizeof out->b
        ? 0
        : TKA_EINVAL;
}

int tka_hash_unmarshal(struct tka_hash *out, const char *s, size_t n, char err[TKA_ERR_MAX])
{
    static const char pre[] = "tka.AUMHash.UnmarshalText: ";
    if (n * 5 / 8 != 32) { /* the reference prints the decoded length, then the text's */
        fmt(err, TKA_ERR_MAX, "%stext wrong length: %zu, want %zu", pre, n * 5 / 8, n);
        return TKA_EINVAL;
    }
    for (size_t i = 0; i < n; i++)
        if (!(ascii_is_upper(s[i]) || (s[i] >= '2' && s[i] <= '7'))) {
            fmt(err, TKA_ERR_MAX, "%sillegal base32 data at input byte %zu", pre, i);
            return TKA_EINVAL;
        }
    return tka_hash_parse(out, s, n);
}

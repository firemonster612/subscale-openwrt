/* Node key signatures: direct, rotation and credential, as tka/sig.go and
 * Authority.NodeKeyAuthorizedWithDetails. Ported from Tailscale v1.104.7,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern const struct cbor_schema tka_nks_schema;
static const struct cbor_field nks_fields[] = {
    {TKA_NKS_CBOR_SIG_KIND, CBOR_KIND_U8, 0, NULL},
    {TKA_NKS_CBOR_PUBKEY, CBOR_KIND_BYTES, CBOR_OMITEMPTY, NULL},
    {TKA_NKS_CBOR_KEY_ID, CBOR_KIND_BYTES, CBOR_OMITEMPTY, NULL},
    {TKA_NKS_CBOR_SIGNATURE, CBOR_KIND_BYTES, CBOR_OMITEMPTY, NULL},
    {TKA_NKS_CBOR_NESTED, CBOR_KIND_STRUCT, CBOR_POINTER | CBOR_OMITEMPTY, &tka_nks_schema},
    {TKA_NKS_CBOR_WRAPPING_PUBKEY, CBOR_KIND_BYTES, CBOR_OMITEMPTY, NULL}};
const struct cbor_schema tka_nks_schema = {nks_fields, 6};

static int parse(struct tka_nks *s, struct cbor_r *r)
{
    uint8_t major;
    uint64_t pairs, key, v;
    if (s->n == TKA_NKS_LEVELS)
        return -1;
    struct tka_nks_level *l = &s->lv[s->n++];
    struct tka_span none = {0, 0, 1};
    *l = (struct tka_nks_level){.pub = none, .key_id = none, .sig = none, .wrap = none};
    l->start = (uint16_t)r->pos;
    if (tka_cbor_head(r, &major, &pairs))
        return -1;
    for (uint64_t i = 0; i < pairs; i++) {
        size_t at = r->pos;
        if (tka_next_pair(r, &key))
            return -1;
        if (key == TKA_NKS_CBOR_SIG_KIND) {
            if (tka_cbor_head(r, &major, &v))
                return -1;
            l->kind = (uint8_t)v;
        } else if (key == TKA_NKS_CBOR_NESTED) {
            l->nested = 1;
            if (parse(s, r))
                return -1;
        } else {
            struct tka_span sp = tka_span_at(r);
            struct tka_span *slot[] = {[TKA_NKS_CBOR_PUBKEY] = &l->pub,
                                       [TKA_NKS_CBOR_KEY_ID] = &l->key_id,
                                       [TKA_NKS_CBOR_SIGNATURE] = &l->sig,
                                       [TKA_NKS_CBOR_WRAPPING_PUBKEY] = &l->wrap};
            *slot[key] = sp;
            if (key == TKA_NKS_CBOR_SIGNATURE) {
                l->sig_start = (uint16_t)at;
                l->sig_end = (uint16_t)r->pos;
            }
        }
    }
    l->end = (uint16_t)r->pos;
    return 0;
}

/* NodeKeySignature.SigHash: the level's encoding without its Signature. */
static void sighash(const struct tka_nks *s, const struct tka_nks_level *l, uint8_t out[32])
{
    const uint8_t *p = s->buf;
    crypto_blake2s_ctx ctx;
    crypto_blake2s_init(&ctx, 32, NULL, 0);
    if (l->sig.nil) {
        crypto_blake2s_update(&ctx, p + l->start, (size_t)(l->end - l->start));
    } else {
        uint8_t head = (uint8_t)(p[l->start] - 1); /* at most 6 pairs: the head is one byte */
        crypto_blake2s_update(&ctx, &head, 1);
        crypto_blake2s_update(&ctx, p + l->start + 1, (size_t)(l->sig_start - l->start - 1));
        crypto_blake2s_update(&ctx, p + l->sig_end, (size_t)(l->end - l->sig_end));
    }
    crypto_blake2s_final(&ctx, out);
}

/* key.NodePublic.MarshalBinary: "np" and the 32-byte key. */
const uint8_t *tka_node_key(const uint8_t *pub, size_t len)
{
    return len == TKA_NODE_KEY_PREFIX_LEN + 32 &&
            !memcmp(pub, TKA_NODE_KEY_PREFIX, TKA_NODE_KEY_PREFIX_LEN)
        ? pub + TKA_NODE_KEY_PREFIX_LEN
        : NULL;
}

/* wrappingPublic: the level's WrappingPubkey, or a rotation's nested one. */
static const struct tka_nks_level *wrapping(const struct tka_nks *s, unsigned i)
{
    for (; i < s->n; i++) {
        if (s->lv[i].wrap.len)
            return &s->lv[i];
        if (s->lv[i].kind != TKA_SIG_ROTATION || !s->lv[i].nested)
            return NULL;
    }
    return NULL;
}

static int verify(const struct tka_nks *s, unsigned i, const uint8_t *node_key,
                  const struct tka_key *key)
{
    const struct tka_nks_level *l = &s->lv[i];
    const uint8_t *p = s->buf;
    uint8_t digest[32];
    if (l->kind != TKA_SIG_CREDENTIAL) {
        const uint8_t *pub = tka_node_key(p + l->pub.off, l->pub.len);
        if (!pub || memcmp(pub, node_key, 32) != 0)
            return TKA_EINVAL;
    }
    sighash(s, l, digest);
    switch (l->kind) {
    case TKA_SIG_ROTATION: {
        const struct tka_nks_level *w = l->nested ? wrapping(s, i + 1) : NULL;
        const struct tka_nks_level *n = &s->lv[i + 1];
        if (!w ||
            tka_ed25519_verify(p + l->sig.off, l->sig.len, p + w->wrap.off, w->wrap.len, digest))
            return TKA_EINVAL;
        const uint8_t *pub = tka_node_key(p + n->pub.off, n->pub.len);
        if (n->kind != TKA_SIG_CREDENTIAL && !pub)
            return TKA_EINVAL;
        return verify(s, i + 1, pub, key);
    }
    case TKA_SIG_DIRECT:
    case TKA_SIG_CREDENTIAL:
        if (l->nested || key->kind != TKA_KEY_25519)
            return TKA_EINVAL;
        return tka_ed25519_verify(p + l->sig.off, l->sig.len, key->pub, key->pub_len, digest)
            ? TKA_EINVAL
            : 0;
    default:
        return TKA_EINVAL;
    }
}

/* authorizingKeyID: the KeyID of the innermost direct or credential signature. */
static const struct tka_span *authorizing_key(const struct tka_nks *s)
{
    for (unsigned i = 0; i < s->n; i++) {
        const struct tka_nks_level *l = &s->lv[i];
        if (l->kind == TKA_SIG_DIRECT || l->kind == TKA_SIG_CREDENTIAL)
            return l->key_id.len ? &l->key_id : NULL;
        if (l->kind != TKA_SIG_ROTATION || !l->nested)
            return NULL;
    }
    return NULL;
}

/* rotationDetails: node keys rotated out, newest first, and the initial signature. A
 * nested Pubkey that is not a node key fails, as UnmarshalBinary does. */
static int rotation(const struct tka_nks *s, struct tka_rotation *d)
{
    memset(d, 0, sizeof *d);
    if (s->lv[0].kind != TKA_SIG_ROTATION)
        return 0;
    d->rotation = 1;
    unsigned i = 1;
    for (; i < s->n; i++) {
        const struct tka_nks_level *l = &s->lv[i];
        if (l->pub.len) {
            const uint8_t *pub = tka_node_key(s->buf + l->pub.off, l->pub.len);
            if (!pub)
                return TKA_EINVAL;
            memcpy(d->prev[d->nprev++].b, pub, 32);
        }
        if (l->kind != TKA_SIG_ROTATION)
            break;
    }
    if (i == s->n)
        i--;
    const struct tka_nks_level *initial = &s->lv[i];
    d->initial_direct = initial->kind == TKA_SIG_DIRECT;
    d->wrapping_len = (uint8_t)(initial->wrap.len <= 32 ? initial->wrap.len : 32);
    memcpy(d->wrapping, s->buf + initial->wrap.off, d->wrapping_len);
    return 0;
}

int tka_nks_parse(struct tka_nks *s, const uint8_t *sig, size_t n)
{
    struct cbor_w w = {s->buf, sizeof s->buf, 0, 0};
    if (tka_cbor_canonical(sig, n, &tka_nks_schema, &w, NULL))
        return w.overflow ? TKA_ELIMIT_NKS : TKA_EINVAL;
    struct cbor_r r = {s->buf, w.len, 0};
    s->n = 0;
    return parse(s, &r) ? TKA_EINVAL : 0;
}

static int authorize(const struct tka_nks *s, const struct tka_state *st,
                     const struct node_public *node_key, struct tka_rotation *details)
{
    if (s->lv[0].kind == TKA_SIG_CREDENTIAL)
        return TKA_EINVAL;
    const struct tka_span *id = authorizing_key(s);
    int k = id ? tka_state_key(st, s->buf + id->off, id->len) : -1;
    if (k < 0 || verify(s, 0, node_key->b, &st->keys[k]))
        return TKA_EINVAL;
    struct tka_rotation unused;
    return rotation(s, details ? details : &unused);
}

int tka_node_key_authorized(const struct tka_state *st, const struct node_public *node_key,
                            const uint8_t *sig, size_t n, struct tka_rotation *details)
{
    struct tka_nks s;
    int rc = tka_nks_parse(&s, sig, n);
    return rc ? rc : authorize(&s, st, node_key, details);
}

int tka_nks_claims(const uint8_t *sig, size_t n, struct tka_nks_claims *out)
{
    struct tka_nks s;
    int rc = tka_nks_parse(&s, sig, n);
    memset(out, 0, sizeof *out);
    if (rc)
        return rc;
    const struct tka_span *pub = &s.lv[0].pub, *id = authorizing_key(&s);
    const struct tka_nks_level *w = wrapping(&s, 0);
    if (pub->len > sizeof out->pub || (id && id->len > sizeof out->key_id) ||
        (w && w->wrap.len > sizeof out->wrap))
        return TKA_EINVAL;
    out->pub_len = (uint8_t)pub->len;
    memcpy(out->pub, s.buf + pub->off, pub->len);
    if (id) {
        out->has_key_id = 1;
        out->key_id_len = (uint8_t)id->len;
        memcpy(out->key_id, s.buf + id->off, id->len);
    }
    if (w) {
        out->wrap_len = (uint8_t)w->wrap.len;
        memcpy(out->wrap, s.buf + w->wrap.off, w->wrap.len);
    }
    return 0;
}

static void node_key_text(char out[64], const uint8_t *p, size_t len)
{
    if (len < TKA_NODE_KEY_PREFIX_LEN ||
        memcmp(p, TKA_NODE_KEY_PREFIX, TKA_NODE_KEY_PREFIX_LEN) != 0) {
        fmt(out, 64, "<error: missing/incorrect type prefix np>");
        return;
    }
    const uint8_t *raw = tka_node_key(p, len);
    if (!raw) {
        fmt(out, 64, "<error: incorrect len for NodePublic (%zu != 34)>", len);
        return;
    }
    static const struct node_public zero;
    struct node_public key;
    memcpy(key.b, raw, sizeof key.b);
    if (key_node_equal(&key, &zero)) {
        out[0] = 0;
        return;
    }
    char short_key[KEY_NODE_SHORT_MAX];
    key_node_short(short_key, &key);
    fmt(out, 64, "[%s]", short_key);
}

static void lock_key_text(char out[71], const uint8_t *p, size_t len)
{
    uint8_t key[32] = {0};
    memcpy(key, p, len < sizeof key ? len : sizeof key);
    fmt_key(out, "tlpub:", key);
}

static size_t level_text(char out[TKA_NKS_LEVEL_TEXT_MAX], const uint8_t *buf,
                         const struct tka_nks_level *level, unsigned depth)
{
    static const char *const kinds[] = {"invalid", "direct", "rotation", "credential"};
    char unknown[24];
    const char *kind = level->kind < sizeof kinds / sizeof *kinds ? kinds[level->kind] : unknown;
    if (kind == unknown)
        fmt(unknown, sizeof unknown, "Sig?<%u>", level->kind);
    int indent = (int)(2 * depth);
    size_t at = fmt(out, TKA_NKS_LEVEL_TEXT_MAX, "%*sSigKind: %s", indent, "", kind);
    if (level->pub.len) {
        char pub[64];
        node_key_text(pub, buf + level->pub.off, level->pub.len);
        at += fmt(out + at, TKA_NKS_LEVEL_TEXT_MAX - at, "\n%*sPubkey: %s", indent, "", pub);
    }
    if (level->key_id.len) {
        char key[71];
        lock_key_text(key, buf + level->key_id.off, level->key_id.len);
        at += fmt(out + at, TKA_NKS_LEVEL_TEXT_MAX - at, "\n%*sKeyID: %s", indent, "", key);
    }
    if (level->wrap.len) {
        char key[71];
        lock_key_text(key, buf + level->wrap.off, level->wrap.len);
        at +=
            fmt(out + at, TKA_NKS_LEVEL_TEXT_MAX - at, "\n%*sWrappingPubkey: %s", indent, "", key);
    }
    if (level->nested)
        at += fmt(out + at, TKA_NKS_LEVEL_TEXT_MAX - at, "\n%*sNested:\n", indent, "");
    return at;
}

void tka_nks_text(char *out, size_t cap, const uint8_t *sig, size_t n)
{
    struct tka_nks parsed;
    if (!n || tka_nks_parse(&parsed, sig, n)) {
        fmt(out, cap, "SigKind: invalid");
        return;
    }
    size_t at = 0;
    for (unsigned i = 0; i < parsed.n && at < cap; i++) {
        char level[TKA_NKS_LEVEL_TEXT_MAX];
        size_t len = level_text(level, parsed.buf, &parsed.lv[i], i);
        at += fmt(out + at, cap - at, "%.*s", (int)len, level);
    }
}

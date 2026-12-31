/* Canonical direct, rotation and credential signatures, including rotation-chain trimming.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/key.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What signing adds to a NodeKeySignature's fields: KeyID, Nested canonically encoded, and
 * the Signature once it is made. */
struct nks_parts {
    const uint8_t *key_id, *nested, *sig;
    size_t nested_len;
};

/* The fields and parts in key order; the length, or 0 when they do not fit cap. */
static size_t put_nks(uint8_t *out, size_t cap, const struct tka_nks_fields *f,
                      const struct nks_parts *p)
{
    struct cbor_w w = {out, cap, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP,
                      1u + !!f->node_key + !!p->key_id + !!p->sig + !!p->nested + !!f->wrap_len);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_SIG_KIND);
    tka_cbor_put_head(&w, CBOR_UINT, f->kind);
    if (f->node_key) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_PUBKEY);
        tka_cbor_put_head(&w, CBOR_BYTES, TKA_NODE_KEY_PREFIX_LEN + 32);
        tka_cbor_put_raw(&w, TKA_NODE_KEY_PREFIX,
                         TKA_NODE_KEY_PREFIX_LEN); /* key.NodePublic.MarshalBinary */
        tka_cbor_put_raw(&w, f->node_key, 32);
    }
    if (p->key_id) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_KEY_ID);
        tka_cbor_put_bytes(&w, p->key_id, 32);
    }
    if (p->sig) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_SIGNATURE);
        tka_cbor_put_bytes(&w, p->sig, 64);
    }
    if (p->nested) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_NESTED);
        tka_cbor_put_raw(&w, p->nested, p->nested_len);
    }
    if (f->wrap_len) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_WRAPPING_PUBKEY);
        tka_cbor_put_bytes(&w, f->wrap, f->wrap_len);
    }
    return w.overflow ? 0 : w.len;
}

size_t tka_nks_sign(uint8_t *out, size_t cap, const struct tka_nks_fields *f,
                    const struct tka_signer *s)
{
    uint8_t digest[32], sig[64];
    /* KeyID is only set for SigDirect and SigCredential. */
    struct nks_parts p = {.key_id = f->kind == TKA_SIG_ROTATION ? NULL : s->pub.b};
    struct tka_nks nested;
    if (f->nested) { /* re-encoded canonically, as Serialize writes the Nested struct */
        if (tka_nks_parse(&nested, f->nested, f->nested_len))
            return 0;
        p.nested = nested.buf + nested.lv[0].start;
        p.nested_len = (size_t)(nested.lv[0].end - nested.lv[0].start);
    }
    size_t n = put_nks(out, cap, f, &p);
    if (n) {
        crypto_blake2s(digest, 32, NULL, 0, out, n); /* SigHash: without its Signature */
        crypto_ed25519_sign(sig, digest, 32, s->seed);
        p.sig = sig;
        n = put_nks(out, cap, f, &p);
    }
    return n;
}

/* maybeTrimRotationSignatureChain keeps at most this many node keys, the most a new rotation
 * can wrap within the CBOR nesting limit. */
enum {
    MAX_PREV_KEYS = 15
};

/* key.NodePublic.MarshalBinary of level l's Pubkey into key; 0, or -1 for other bytes. */
static int level_node_key(const struct tka_nks *s, const struct tka_nks_level *l, uint8_t key[32])
{
    const uint8_t *pub = tka_node_key(s->buf + l->pub.off, l->pub.len);
    if (!pub)
        return -1;
    memcpy(key, pub, 32);
    return 0;
}

/* A rotation's chain, as maybeTrimRotationSignatureChain walks it: the number of node keys
 * it names (prevPubkeys), the newest MAX_PREV_KEYS - 1 of them into prev, and in inner the
 * signature it ends with, empty when it ends with a rotation without one. *rebuildable is 0
 * when one of the keys in prev is not a node key. */
static unsigned rotation_chain(const struct tka_nks *s, uint8_t prev[][32], uint8_t *inner,
                               size_t *inner_len, int *rebuildable)
{
    unsigned keys = 1;
    *rebuildable = !level_node_key(s, &s->lv[0], prev[0]);
    *inner_len = 0;
    for (unsigned i = 1; i < s->n && s->lv[i - 1].nested; i++) {
        const struct tka_nks_level *l = &s->lv[i];
        if (l->pub.len) {
            if (keys < MAX_PREV_KEYS - 1 && level_node_key(s, l, prev[keys]))
                *rebuildable = 0;
            keys++;
        }
        if (l->kind != TKA_SIG_ROTATION) {
            *inner_len = (size_t)(l->end - l->start);
            memcpy(inner, s->buf + l->start, *inner_len);
            break;
        }
    }
    return keys;
}

size_t tka_nks_resign(uint8_t *out, size_t cap, const struct tka_signer *signer,
                      const struct node_public *node_key, const uint8_t *old, size_t old_len)
{
    uint8_t inner[TKA_NKS_MAX];
    uint8_t prev[MAX_PREV_KEYS - 1][32], top[32];
    size_t inner_len = 0;
    int rebuildable = 1;
    struct tka_nks s;
    if (tka_nks_parse(&s, old, old_len))
        return 0;
    if (!level_node_key(&s, &s.lv[0], top) && !memcmp(top, node_key->b, 32)) {
        if (old_len > cap)
            return 0; /* the old signature already signs this key: send it as it is */
        memcpy(out, old, old_len);
        return old_len;
    }
    struct tka_nks_fields f = {.kind = TKA_SIG_ROTATION, .node_key = node_key->b};
    unsigned keys = s.lv[0].kind == TKA_SIG_ROTATION
        ? rotation_chain(&s, prev, inner, &inner_len, &rebuildable)
        : 1;
    if (keys <= MAX_PREV_KEYS) {
        f.nested = old;
        f.nested_len = old_len;
        return tka_nks_sign(out, cap, &f, signer);
    }
    if (!rebuildable)
        return 0;
    /* Rebuild the newest keys over the signature the chain started with. */
    for (int i = MAX_PREV_KEYS - 2; i >= 0; i--) {
        const struct tka_nks_fields link = {.kind = TKA_SIG_ROTATION,
                                            .node_key = prev[i],
                                            .nested = inner_len ? inner : NULL,
                                            .nested_len = inner_len};
        inner_len = tka_nks_sign(out, cap, &link, signer);
        if (!inner_len || inner_len > sizeof inner)
            return 0;
        memcpy(inner, out, inner_len);
    }
    f.nested = inner;
    f.nested_len = inner_len;
    return tka_nks_sign(out, cap, &f, signer);
}

/* Key authority state: keys, applying verified AUMs and aumVerify, as tka/state.go, key.go
 * and tka.go. Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_json.h"
#include "tka/tka_testing.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MAX_KEY_VOTES = 4096,
    MAX_META_BYTES = 512
};

int tka_key_parse(const uint8_t *p, size_t n, struct tka_key *k)
{
    struct cbor_r r = {p, n, 0};
    uint8_t major;
    uint64_t pairs, key, v;
    memset(k, 0, sizeof *k);
    if (tka_cbor_head(&r, &major, &pairs))
        return TKA_EINVAL;
    for (uint64_t i = 0; i < pairs; i++) {
        if (tka_next_pair(&r, &key))
            return TKA_EINVAL;
        if (key == TKA_KEY_CBOR_PUBLIC || key == TKA_KEY_CBOR_META) {
            struct tka_span s = tka_span_at(&r);
            if (key == TKA_KEY_CBOR_META) {
                k->meta_off = s.off;
                k->meta_len = s.len;
            } else if (s.len > sizeof k->pub)
                return TKA_EINVAL;
            else {
                memcpy(k->pub, p + s.off, s.len);
                k->pub_len = (uint8_t)s.len;
            }
        } else if (!tka_cbor_head(&r, &major, &v)) {
            if (key == TKA_KEY_CBOR_KIND)
                k->kind = (uint8_t)v;
            else
                k->votes = v;
        }
    }
    return 0;
}

/* Sum of key and value lengths of a canonical map[string]string. */
static size_t meta_bytes(const uint8_t *p, size_t n)
{
    struct cbor_r r = {p, n, 0};
    uint8_t major;
    uint64_t pairs, len;
    size_t total = 0;
    if (!n || tka_cbor_head(&r, &major, &pairs))
        return 0;
    for (uint64_t i = 0; i < 2 * pairs && !tka_cbor_head(&r, &major, &len); i++) {
        r.pos += (size_t)len;
        total += (size_t)len;
    }
    return total;
}

const char *tka_key_problem(const struct tka_key *k, const uint8_t *meta, char out[64])
{
    char kind[16];
    size_t bytes = meta_bytes(meta + k->meta_off, k->meta_len);
    if (k->votes > MAX_KEY_VOTES)
        fmt(out, 64, "excessive key weight: %llu > %d", (unsigned long long)k->votes,
            MAX_KEY_VOTES);
    else if (!k->votes)
        fmt(out, 64, "key votes must be non-zero");
    else if (bytes > MAX_META_BYTES)
        fmt(out, 64, "key metadata too big (%zu > %d)", bytes, MAX_META_BYTES);
    else if (k->kind != TKA_KEY_25519)
        fmt(out, 64, "unrecognized key kind: %s", tka_key_kind_name(k->kind, kind));
    else
        return NULL;
    return out;
}

int tka_key_valid(const struct tka_key *k, const uint8_t *meta)
{
    char text[64];
    return tka_key_problem(k, meta, text) ? TKA_EINVAL : 0;
}

int tka_key_parse_id(const uint8_t *p, size_t n, struct tka_key *k, char err[TKA_ERR_MAX])
{
    char kind[16];
    if (tka_key_parse(p, n, k)) {
        fmt(err, TKA_ERR_MAX, "invalid key");
        return TKA_EINVAL;
    }
    if (k->kind == TKA_KEY_25519)
        return 0;
    fmt(err, TKA_ERR_MAX, "unknown key kind: %s", tka_key_kind_name(k->kind, kind));
    return TKA_EINVAL;
}

/* Copies a key's metadata into the arena, compacting the metadata of the keys already in s
 * when it is full. Key replaced (-1: none) is about to get this metadata, so its old
 * metadata neither counts nor survives compaction. s is unchanged on failure; callers set
 * the key only after this succeeds. */
static int meta_put(struct tka_state *s, const uint8_t *meta, size_t len, int replaced,
                    uint16_t *off)
{
    size_t live = 0;
    for (unsigned i = 0; i < s->nkeys; i++)
        live += (int)i == replaced ? 0 : s->keys[i].meta_len;
    if (len > sizeof s->meta - live)
        return TKA_ELIMIT_META;
    if (len > sizeof s->meta - s->meta_used) {
        uint8_t packed[TKA_META_ARENA];
        uint16_t used = 0;
        for (unsigned i = 0; i < s->nkeys; i++) {
            if ((int)i == replaced)
                continue;
            memcpy(packed + used, s->meta + s->keys[i].meta_off, s->keys[i].meta_len);
            s->keys[i].meta_off = used;
            used = (uint16_t)(used + s->keys[i].meta_len);
        }
        memcpy(s->meta, packed, used);
        s->meta_used = used;
    }
    memmove(s->meta + s->meta_used, meta, len);
    *off = s->meta_used;
    s->meta_used = (uint16_t)(s->meta_used + len);
    return 0;
}

static int state_keys(struct tka_state *s, struct cbor_r *r)
{
    uint8_t major;
    uint64_t count;
    if (tka_cbor_null(r))
        return 0;
    if (tka_cbor_head(r, &major, &count))
        return TKA_EINVAL;
    if (count > TKA_MAX_KEYS)
        return TKA_ELIMIT_KEYS;
    for (unsigned i = 0; i < count; i++) {
        size_t at = r->pos;
        struct tka_key k;
        if (tka_cbor_skip(r, 1) || tka_key_parse(r->p + at, r->pos - at, &k))
            return TKA_EINVAL;
        int rc = meta_put(s, r->p + at + k.meta_off, k.meta_len, -1, &k.meta_off);
        if (rc)
            return rc;
        s->keys[s->nkeys++] = k;
    }
    return 0;
}

static int state_disablements(struct tka_state *s, struct cbor_r *r)
{
    uint8_t major;
    uint64_t count;
    if (tka_cbor_null(r))
        return 0;
    if (tka_cbor_head(r, &major, &count) || count > TKA_MAX_DISABLEMENT)
        return TKA_EINVAL;
    for (unsigned i = 0; i < count; i++) {
        struct tka_span v = tka_span_at(r);
        if (v.len > 32)
            return TKA_EINVAL;
        memcpy(s->disable[i], r->p + v.off, v.len);
        s->disable_len[i] = (uint8_t)v.len;
    }
    s->ndisable = (uint8_t)count;
    return 0;
}

int tka_aum_state(const struct tka_aum *a, struct tka_state *s)
{
    memset(s, 0, sizeof *s);
    if (a->state.nil)
        return TKA_EINVAL;
    struct cbor_r r = {a->raw + a->state.off, a->state.len, 0};
    uint8_t major;
    uint64_t pairs, key, v;
    if (tka_cbor_head(&r, &major, &pairs))
        return TKA_EINVAL;
    for (uint64_t i = 0; i < pairs; i++) {
        int rc = 0;
        if (tka_next_pair(&r, &key))
            return TKA_EINVAL;
        if (key == TKA_STATE_CBOR_LAST_AUM_HASH) {
            struct tka_span h = tka_span_at(&r);
            s->has_last = !h.nil;
            memcpy(s->last.b, r.p + h.off, h.nil ? 0 : sizeof s->last.b);
        } else if (key == TKA_STATE_CBOR_DISABLEMENT_VALUES)
            rc = state_disablements(s, &r);
        else if (key == TKA_STATE_CBOR_KEYS)
            rc = state_keys(s, &r);
        else if (tka_cbor_head(&r, &major, &v))
            rc = TKA_EINVAL;
        else if (key == TKA_STATE_CBOR_ID1)
            s->id1 = v;
        else
            s->id2 = v;
        if (rc)
            return rc;
    }
    return 0;
}

int tka_aum_state_id(const struct tka_aum *a, uint64_t id[2])
{
    struct cbor_r r = {a->raw + a->state.off, a->state.len, 0};
    uint8_t major;
    uint64_t pairs, key;
    id[0] = id[1] = 0;
    if (a->state.nil || tka_cbor_head(&r, &major, &pairs))
        return TKA_EINVAL;
    for (uint64_t i = 0; i < pairs; i++) {
        if (tka_next_pair(&r, &key))
            return TKA_EINVAL;
        int bad = key == TKA_STATE_CBOR_ID1 || key == TKA_STATE_CBOR_ID2
            ? tka_cbor_head(&r, &major, &id[key - TKA_STATE_CBOR_ID1])
            : tka_cbor_skip(&r, 1);
        if (bad)
            return TKA_EINVAL;
    }
    return 0;
}

int tka_state_key(const struct tka_state *s, const uint8_t *id, size_t len)
{
    for (unsigned i = 0; i < s->nkeys; i++)
        if (s->keys[i].pub_len == len && !memcmp(s->keys[i].pub, id, len))
            return (int)i;
    return -1;
}

static int add_key(struct tka_state *s, const struct tka_aum *a)
{
    struct tka_key k;
    const uint8_t *p = a->raw + a->key.off;
    if (a->key.nil || tka_key_parse(p, a->key.len, &k) || k.kind != TKA_KEY_25519 ||
        tka_state_key(s, k.pub, k.pub_len) >= 0)
        return TKA_EINVAL;
    if (s->nkeys == TKA_MAX_KEYS)
        return TKA_ELIMIT_KEYS;
    int rc = meta_put(s, p + k.meta_off, k.meta_len, -1, &k.meta_off);
    if (!rc)
        s->keys[s->nkeys++] = k;
    return rc;
}

static int update_key(struct tka_state *s, const struct tka_aum *a)
{
    int i = tka_state_key(s, a->raw + a->key_id.off, a->key_id.len);
    if (i < 0)
        return TKA_EINVAL;
    struct tka_key k = s->keys[i];
    const uint8_t *meta = s->meta;
    if (a->has_votes)
        k.votes = a->votes;
    if (a->present & TKA_AUM_HAS_META) {
        meta = a->raw;
        k.meta_off = a->meta.off;
        k.meta_len = a->meta.len;
    }
    if (tka_key_valid(&k, meta))
        return TKA_EINVAL;
    if (meta == a->raw) {
        int rc = meta_put(s, a->raw + k.meta_off, k.meta_len, i, &k.meta_off);
        if (rc)
            return rc;
    }
    s->keys[i] = k;
    return 0;
}

static int remove_key(struct tka_state *s, const struct tka_aum *a)
{
    int i = tka_state_key(s, a->raw + a->key_id.off, a->key_id.len);
    if (i < 0)
        return TKA_EINVAL;
    memmove(&s->keys[i], &s->keys[i + 1], (s->nkeys - (unsigned)i - 1) * sizeof s->keys[0]);
    s->nkeys--;
    return 0;
}

int tka_state_apply(struct tka_state *s, struct tka_verified v)
{
    static struct tka_state next; /* a checkpoint's, so s is unchanged on failure */
    const struct tka_aum *a = v.a;
    int rc = 0;
    if (s->has_last &&
        (a->prev.len != 32 || memcmp(s->last.b, a->raw + a->prev.off, sizeof s->last.b) != 0))
        return TKA_EINVAL;
    switch (a->kind) {
    case TKA_AUM_CHECKPOINT:
        rc = tka_aum_state(a, &next);
        if (!rc && (next.id1 != s->id1 || next.id2 != s->id2))
            rc = TKA_EINVAL;
        if (!rc)
            *s = next;
        break;
    case TKA_AUM_ADD_KEY:
        rc = add_key(s, a);
        break;
    case TKA_AUM_UPDATE_KEY:
        rc = update_key(s, a);
        break;
    case TKA_AUM_REMOVE_KEY:
        rc = remove_key(s, a);
        break;
    default:
        break; /* NoOp, and unknown kinds old clients ignore */
    }
    if (!rc) {
        tka_aum_hash(a, &s->last);
        s->has_last = 1;
    }
    return rc;
}

int tka_ed25519_verify(const uint8_t *sig, size_t sig_len, const uint8_t *pub, size_t pub_len,
                       const uint8_t digest[32])
{
    if (sig_len != 64 || pub_len != 32)
        return -1;
    return crypto_ed25519_verify(sig, digest, 32, pub);
}

struct tka_verified tka_test_verified(const struct tka_aum *a)
{
    return (struct tka_verified){a};
}

int tka_aum_verify(const struct tka_aum *a, const struct tka_state *s, struct tka_verified *out)
{
    struct tka_hash parent;
    uint8_t digest[32];
    int rc = tka_aum_validate(a);
    if (rc)
        return rc;
    if (s->has_last && (!tka_aum_parent(a, &parent) || !tka_hash_equal(&parent, &s->last)))
        return TKA_EINVAL;
    if (!a->nsigs)
        return TKA_EINVAL;
    tka_aum_sighash(a, digest);
    for (unsigned i = 0; i < a->nsigs; i++) {
        int k = tka_state_key(s, a->raw + a->sig_key[i].off, a->sig_key[i].len);
        if (k < 0 || s->keys[k].kind != TKA_KEY_25519 ||
            tka_ed25519_verify(a->raw + a->sig[i].off, a->sig[i].len, s->keys[k].pub,
                               s->keys[k].pub_len, digest))
            return TKA_EINVAL;
    }
    if (a->kind == TKA_AUM_REMOVE_KEY && s->nkeys == 1 && a->key_id.len == s->keys[0].pub_len &&
        !memcmp(a->raw + a->key_id.off, s->keys[0].pub, a->key_id.len))
        return TKA_EINVAL;
    out->a = a;
    return 0;
}

int tka_disablement_valid(const struct tka_state *s, const uint8_t derived[32])
{
    int valid = 0;
    for (unsigned i = 0; i < s->ndisable; i++)
        valid |= s->disable_len[i] == 32 && crypto_equal(derived, s->disable[i], 32);
    return valid;
}

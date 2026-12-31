/* Changes to an authority: tka.Create's genesis checkpoint, the UpdateBuilder's AddKey,
 * RemoveKey and checkpoint AUMs, each signed (or co-signed) as key.NLPrivate.SignAUM does,
 * and a retroactive revocation's checkpoint (MakeRetroactiveRevocation). Everything is
 * written in Go's canonical encoding, so hashes and signatures equal the reference's.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    CHECKPOINT_EVERY = 50,
    SIG_ENTRY = 3 + 1 + 34 + 1 + 66 /* key 23, array, map; KeyID; Signature */
};
static const uint8_t null = CBOR_NULL;

int tka_fail(char err[TKA_ERR_MAX], int rc, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    vfmt(err, TKA_ERR_MAX, f, ap);
    va_end(ap);
    return rc;
}

/* rc, a TKA_ELIMIT_* code, with its bound's text after prefix in err. */
static int over_limit(char err[TKA_ERR_MAX], const char *prefix, int rc)
{
    return tka_fail(err, rc, "%s" TKA_LIMIT_TEXT("%s"), prefix, tka_limit_reason(rc));
}

static void put_uint(struct cbor_w *w, uint64_t key, uint64_t v)
{
    tka_cbor_put_head(w, CBOR_UINT, key);
    tka_cbor_put_head(w, CBOR_UINT, v);
}

/* An unsigned AUM's map head, MessageKind and PrevAUMHash (null without a parent). */
static void put_aum_head(struct cbor_w *w, unsigned pairs, unsigned kind,
                         const struct tka_hash *parent)
{
    tka_cbor_put_head(w, CBOR_MAP, pairs);
    put_uint(w, TKA_AUM_CBOR_MESSAGE_KIND, kind);
    tka_cbor_put_head(w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
    if (parent)
        tka_cbor_put_bytes(w, parent->b, sizeof parent->b);
    else
        tka_cbor_put_raw(w, &null, 1);
}

/* Takes the encoding w wrote into a->raw; present: the keys holding a non-null value. */
static int finish_aum(struct tka_aum *a, const struct cbor_w *w, uint32_t present)
{
    if (w->overflow)
        return TKA_ELIMIT_AUM;
    a->len = (uint16_t)w->len;
    a->present = present;
    return tka_aum_views(a);
}

int tka_aum_sign(struct tka_aum *a, const struct tka_signer *s)
{
    uint8_t digest[32], sig[64];
    if (a->nsigs == TKA_MAX_SIGS)
        return TKA_ELIMIT_SIGS;
    if ((size_t)a->len + SIG_ENTRY > sizeof a->raw)
        return TKA_ELIMIT_AUM;
    tka_aum_sighash(a, digest);
    crypto_ed25519_sign(sig, digest, 32, s->seed);
    struct cbor_w w = {a->raw, sizeof a->raw, a->len, 0};
    /* Signatures is the last key; at most TKA_MAX_SIGS entries keep its array head one byte,
     * and an AUM's at most 8 pairs its map head. */
    if (a->nsigs) {
        a->raw[a->sig_at + 1]++;
    } else {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_SIGNATURES);
        tka_cbor_put_head(&w, CBOR_ARRAY, 1);
        a->raw[0]++;
    }
    tka_cbor_put_head(&w, CBOR_MAP, 2);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_SIG_CBOR_KEY_ID);
    tka_cbor_put_bytes(&w, s->pub.b, 32);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_SIG_CBOR_SIGNATURE);
    tka_cbor_put_bytes(&w, sig, 64);
    return finish_aum(a, &w, a->present | TKA_AUM_HAS_SIGNATURES);
}

int tka_create(struct tka_aum *out, const struct tka_genesis *g, const struct tka_signer *s,
               char err[TKA_ERR_MAX])
{
    int rc = tka_checkpoint_valid(g, "invalid state: checkpoint state: ", err);
    if (rc)
        return rc;
    struct cbor_w w = {out->raw, sizeof out->raw, 0, 0};
    put_aum_head(&w, 3, TKA_AUM_CHECKPOINT, NULL);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_STATE);
    tka_cbor_put_head(&w, CBOR_MAP, 3u + !!g->id[0] + !!g->id[1]);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_LAST_AUM_HASH);
    tka_cbor_put_raw(&w, &null, 1);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_DISABLEMENT_VALUES);
    tka_cbor_put_head(&w, CBOR_ARRAY, g->ndisable);
    tka_cbor_put_raw(&w, g->disable, g->disable_len);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_KEYS);
    tka_cbor_put_head(&w, CBOR_ARRAY, g->nkeys);
    tka_cbor_put_raw(&w, g->keys, g->keys_len);
    for (unsigned i = 0; i < 2; i++)
        if (g->id[i])
            put_uint(&w, TKA_STATE_CBOR_ID1 + i, g->id[i]);
    rc = finish_aum(out, &w, TKA_AUM_HAS_KIND | TKA_AUM_HAS_STATE);
    if (!rc)
        rc = tka_aum_sign(out, s);
    /* Bootstrap: the state must fit ours, and the signer must be one of its keys. */
    bool trusted = false;
    if (!rc)
        rc = tka_checkpoint_trusts(out, &s->pub, &trusted);
    if (rc)
        return tka_over_limit(rc) ? over_limit(err, "", rc) : tka_fail(err, rc, "invalid genesis");
    if (!trusted)
        return tka_fail(err, TKA_EINVAL,
                        "invalid bootstrap: bad keyID on signature 0: key not found");
    return 0;
}

void tka_builder_start(struct tka_builder *b, const struct tka_state *s,
                       const struct tka_hash *head)
{
    b->state = *s;
    b->parent = *head;
    b->n = 0;
}

/* The builder's update, trusted because this node made and signed it. */
static struct tka_verified self_signed(const struct tka_builder *b)
{
    return (struct tka_verified){b->aum};
}

/* mkUpdate for the unsigned AUM in b->aum: sign, check, apply to the builder's state, emit. */
static int make_update(struct tka_builder *b, char err[TKA_ERR_MAX])
{
    struct tka_aum *a = b->aum;
    struct tka_key k;
    char why[64];
    int rc = tka_aum_sign(a, b->signer);
    if (rc)
        return tka_over_limit(rc) ? over_limit(err, "", rc) : tka_fail(err, rc, "signing failed");
    if (a->kind == TKA_AUM_ADD_KEY && !tka_key_parse(a->raw + a->key.off, a->key.len, &k) &&
        tka_key_problem(&k, a->raw + a->key.off, why))
        return tka_fail(err, TKA_EINVAL, "generated update was invalid: %s", why);
    if (tka_aum_validate(a))
        return tka_fail(err, TKA_EINVAL, "generated update was invalid");
    rc = tka_state_apply(&b->state, self_signed(b));
    if (rc)
        return tka_over_limit(rc) ? over_limit(err, "update cannot be applied: ", rc)
                                  : tka_fail(err, rc, "update cannot be applied");
    tka_aum_hash(a, &b->parent);
    b->n++;
    if (b->emit(b->ctx, a)) {
        *err = 0; /* the caller's output is full; it names its own bound */
        return TKA_ELIMIT;
    }
    return 0;
}

int tka_builder_add_key(struct tka_builder *b, const uint8_t *key, size_t n, char err[TKA_ERR_MAX])
{
    struct tka_key k;
    char hex[65];
    if (tka_key_parse_id(key, n, &k, err))
        return TKA_EINVAL;
    hex_encode(hex, k.pub, k.pub_len);
    if (tka_state_key(&b->state, k.pub, k.pub_len) >= 0)
        return tka_fail(err, TKA_EINVAL, "cannot add key tlpub:%s: already exists", hex);
    if (b->state.nkeys >= TKA_MAX_KEYS)
        return over_limit(err, "", TKA_ELIMIT_KEYS);
    struct cbor_w w = {b->aum->raw, sizeof b->aum->raw, 0, 0};
    put_aum_head(&w, 3, TKA_AUM_ADD_KEY, &b->parent);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_KEY);
    tka_cbor_put_raw(&w, key, n);
    int rc = finish_aum(b->aum, &w, TKA_AUM_HAS_KIND | TKA_AUM_HAS_PREV | TKA_AUM_HAS_KEY);
    return rc ? over_limit(err, "", rc) : make_update(b, err);
}

int tka_builder_remove_key(struct tka_builder *b, const uint8_t *key, size_t n,
                           char err[TKA_ERR_MAX])
{
    struct tka_key k;
    char hex[65];
    if (tka_key_parse_id(key, n, &k, err))
        return TKA_EINVAL;
    if (tka_state_key(&b->state, k.pub, k.pub_len) < 0) {
        hex_encode(hex, k.pub, k.pub_len);
        return tka_fail(err, TKA_EINVAL, "failed reading key %s: key not found", hex);
    }
    struct cbor_w w = {b->aum->raw, sizeof b->aum->raw, 0, 0};
    put_aum_head(&w, 3, TKA_AUM_REMOVE_KEY, &b->parent);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_KEY_ID);
    tka_cbor_put_bytes(&w, k.pub, k.pub_len);
    int rc = finish_aum(b->aum, &w, TKA_AUM_HAS_KIND | TKA_AUM_HAS_PREV | TKA_AUM_HAS_KEY_ID);
    return rc ? over_limit(err, "", rc) : make_update(b, err);
}

/* A Key of the state as Go encodes it: Meta only when set. */
static void put_key(struct cbor_w *w, const struct tka_key *k, const uint8_t *meta)
{
    tka_cbor_put_head(w, CBOR_MAP, 3u + !!k->meta_len);
    put_uint(w, TKA_KEY_CBOR_KIND, k->kind);
    put_uint(w, TKA_KEY_CBOR_VOTES, k->votes);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_PUBLIC);
    tka_cbor_put_bytes(w, k->pub, k->pub_len);
    if (k->meta_len) {
        tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_META);
        tka_cbor_put_raw(w, meta + k->meta_off, k->meta_len);
    }
}

/* A checkpoint's State: s without LastAUMHash and without the keys whose bit is set in skip. */
_Static_assert(TKA_MAX_KEYS <= 64, "one skip bit per key");
static void put_state(struct cbor_w *w, const struct tka_state *s, uint64_t skip)
{
    unsigned nkeys = 0;
    for (unsigned i = 0; i < s->nkeys; i++)
        nkeys += !(skip >> i & 1);
    tka_cbor_put_head(w, CBOR_UINT, TKA_AUM_CBOR_STATE);
    tka_cbor_put_head(w, CBOR_MAP, 3u + !!s->id1 + !!s->id2);
    tka_cbor_put_head(w, CBOR_UINT, TKA_STATE_CBOR_LAST_AUM_HASH);
    tka_cbor_put_raw(w, &null, 1);
    tka_cbor_put_head(w, CBOR_UINT, TKA_STATE_CBOR_DISABLEMENT_VALUES);
    tka_cbor_put_head(w, CBOR_ARRAY, s->ndisable);
    for (unsigned i = 0; i < s->ndisable; i++)
        tka_cbor_put_bytes(w, s->disable[i], s->disable_len[i]);
    tka_cbor_put_head(w, CBOR_UINT, TKA_STATE_CBOR_KEYS);
    tka_cbor_put_head(w, CBOR_ARRAY, nkeys);
    for (unsigned i = 0; i < s->nkeys; i++)
        if (!(skip >> i & 1))
            put_key(w, &s->keys[i], s->meta);
    if (s->id1)
        put_uint(w, TKA_STATE_CBOR_ID1, s->id1);
    if (s->id2)
        put_uint(w, TKA_STATE_CBOR_ID2, s->id2);
}

/* generateCheckpoint: the builder's state. */
static int checkpoint(struct tka_builder *b, char err[TKA_ERR_MAX])
{
    struct cbor_w w = {b->aum->raw, sizeof b->aum->raw, 0, 0};
    put_aum_head(&w, 3, TKA_AUM_CHECKPOINT, &b->parent);
    put_state(&w, &b->state, 0);
    int rc = finish_aum(b->aum, &w, TKA_AUM_HAS_KIND | TKA_AUM_HAS_PREV | TKA_AUM_HAS_STATE);
    return rc ? over_limit(err, "generating checkpoint: ", rc) : make_update(b, err);
}

uint64_t tka_revoked(const struct tka_state *s, const struct tka_revoke *r)
{
    struct cbor_r in = {r->ids, r->ids_len, 0};
    uint64_t skip = 0;
    for (unsigned i = 0; i < r->nids; i++) {
        uint8_t major;
        uint64_t len;
        if (tka_cbor_head(&in, &major, &len) || (major == CBOR_BYTES && len > in.n - in.pos))
            break;
        if (major != CBOR_BYTES)
            continue; /* a nil KeyID */
        int k = tka_state_key(s, in.p + in.pos, (size_t)len);
        in.pos += (size_t)len;
        if (k >= 0)
            skip |= (uint64_t)1 << k;
    }
    return skip;
}

int tka_revocation(struct tka_aum *out, struct tka_store *s, const struct tka_authority *a,
                   const struct tka_revoke *r, char err[TKA_ERR_MAX])
{
    struct tka_hash parent;
    uint64_t skip = tka_revoked(&a->state, r);
    if (r->fork) {
        parent = *r->fork;
    } else {
        if (!skip)
            return tka_fail(err, TKA_EINVAL, "no provided key is currently trusted");
        int rc = tka_rewrite_parent(a, s, r, &parent);
        if (rc)
            return tka_over_limit(rc)
                ? over_limit(err, "finding parent: ", rc)
                : tka_fail(err, rc, "finding parent: reading the AUM store failed");
    }
    if (skip == (a->state.nkeys == 64 ? ~(uint64_t)0 : ((uint64_t)1 << a->state.nkeys) - 1))
        return tka_fail(err, TKA_EINVAL, "cannot revoke all trusted keys");
    struct cbor_w w = {out->raw, sizeof out->raw, 0, 0};
    put_aum_head(&w, 3, TKA_AUM_CHECKPOINT, &parent);
    put_state(&w, &a->state, skip);
    int rc = finish_aum(out, &w, TKA_AUM_HAS_KIND | TKA_AUM_HAS_PREV | TKA_AUM_HAS_STATE);
    if (rc)
        return over_limit(err, "", rc);
    return tka_aum_validate(out) ? tka_fail(err, TKA_EINVAL, "invalid checkpoint") : 0;
}

int tka_builder_finalize(struct tka_builder *b, struct tka_store *s, const struct tka_hash *head,
                         char err[TKA_ERR_MAX])
{
    struct tka_hash cursor = *head;
    char text[TKA_HASH_TEXT];
    for (unsigned i = b->n; i < CHECKPOINT_EVERY; i++) {
        int rc = tka_store_get(s, &cursor, b->aum);
        if (rc == TKA_ENOENT)
            return 0; /* the chain is shorter than the checkpoint interval */
        if (rc) {
            tka_hash_text(text, &cursor);
            return tka_fail(err, rc, "reading AUM (%s): error %d", text, rc);
        }
        if (b->aum->kind == TKA_AUM_CHECKPOINT || !tka_aum_parent(b->aum, &cursor))
            return 0;
    }
    return checkpoint(b, err);
}

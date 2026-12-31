/* AUMs for tests: canonical CBOR signed by two fixture keys, each trusted with one vote. */
#ifndef SUBSCALE_TEST_TKA_FIXTURE_H
#define SUBSCALE_TEST_TKA_FIXTURE_H
#include "../support/check.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct tka_fixture_aum {
    uint8_t b[TKA_AUM_MAX];
    size_t n;
};
static uint8_t tka_fixture_seed[2][32], tka_fixture_pub[2][32];

static inline void tka_fixture_keys(void)
{
    for (int i = 0; i < 2; i++) {
        memset(tka_fixture_seed[i], i + 1, 32);
        crypto_ed25519_pubkey(tka_fixture_pub[i], tka_fixture_seed[i]);
    }
}

/* Sign node directly, then rotate it through 15 distinct node keys. */
static inline size_t tka_fixture_self_rotations(uint8_t sig[TKA_NKS_MAX], struct node_public *node,
                                                const struct tka_signer *signer)
{
    const struct tka_nks_fields fields = {.kind = TKA_SIG_DIRECT,
                                          .node_key = node->b,
                                          .wrap = signer->pub.b,
                                          .wrap_len = sizeof signer->pub.b};
    size_t len = tka_nks_sign(sig, TKA_NKS_MAX, &fields, signer);
    for (unsigned i = 0; i < 15; i++) {
        uint8_t previous[TKA_NKS_MAX];
        CHECK(len);
        memcpy(previous, sig, len);
        node->b[0]++;
        len = tka_nks_resign(sig, TKA_NKS_MAX, signer, node, previous, len);
    }
    CHECK(len);
    return len;
}

/* A Key with one vote: fixture key i, or a made-up one from i = 2 on. */
static inline void tka_fixture_put_key(struct cbor_w *w, unsigned i)
{
    const uint8_t other[32] = {(uint8_t)i, 2};
    tka_cbor_put_head(w, CBOR_MAP, 3);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_KIND);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_25519);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_VOTES);
    tka_cbor_put_head(w, CBOR_UINT, 1);
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_PUBLIC);
    tka_cbor_put_bytes(w, i < 2 ? tka_fixture_pub[i] : other, 32);
}

/* An AUM of kind: fields hold its next pairs map entries; signers is a mask of fixture keys. */
static inline void tka_fixture_aum(struct tka_fixture_aum *out, uint8_t kind, const uint8_t *fields,
                                   size_t n, unsigned pairs, unsigned signers)
{
    static struct tka_aum body; /* SigHash is over the canonical form */
    uint8_t digest[32], sig[64];
    struct cbor_w w = {out->b, sizeof out->b, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP, pairs + 1);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_MESSAGE_KIND);
    tka_cbor_put_head(&w, CBOR_UINT, kind);
    tka_cbor_put_raw(&w, fields, n);
    CHECK(!tka_aum_load(&body, out->b, w.len));
    tka_aum_sighash(&body, digest);
    out->b[0]++; /* one more pair: the signatures */
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_SIGNATURES);
    tka_cbor_put_head(&w, CBOR_ARRAY, (uint64_t)((signers & 1) + (signers >> 1 & 1)));
    for (unsigned k = 0; k < 2; k++) {
        if (!(signers >> k & 1))
            continue;
        crypto_ed25519_sign(sig, digest, 32, tka_fixture_seed[k]);
        tka_cbor_put_head(&w, CBOR_MAP, 2);
        tka_cbor_put_head(&w, CBOR_UINT, TKA_SIG_CBOR_KEY_ID);
        tka_cbor_put_bytes(&w, tka_fixture_pub[k], 32);
        tka_cbor_put_head(&w, CBOR_UINT, TKA_SIG_CBOR_SIGNATURE);
        tka_cbor_put_bytes(&w, sig, 64);
    }
    CHECK(!w.overflow);
    out->n = w.len;
}

/* f into a and its hash into hash. */
static inline void tka_fixture_load(struct tka_aum *a, const struct tka_fixture_aum *f,
                                    struct tka_hash *hash)
{
    CHECK(!tka_aum_load(a, f->b, f->n));
    tka_aum_hash(a, hash);
}

/* A checkpoint after parent (NULL: a genesis) trusting keys 0 to nkeys - 1, signed by
 * key 0. */
static inline void tka_fixture_checkpoint(struct tka_fixture_aum *out,
                                          const struct tka_hash *parent, unsigned nkeys)
{
    static uint8_t fields[TKA_AUM_MAX];
    const uint8_t disablement[32] = {7};
    struct cbor_w w = {fields, sizeof fields, 0, 0};
    if (parent) {
        tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
        tka_cbor_put_bytes(&w, parent->b, sizeof parent->b);
    }
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_STATE);
    tka_cbor_put_head(&w, CBOR_MAP, 2);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_DISABLEMENT_VALUES);
    tka_cbor_put_head(&w, CBOR_ARRAY, 1);
    tka_cbor_put_bytes(&w, disablement, 32);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_STATE_CBOR_KEYS);
    tka_cbor_put_head(&w, CBOR_ARRAY, nkeys);
    for (unsigned i = 0; i < nkeys; i++)
        tka_fixture_put_key(&w, i);
    tka_fixture_aum(out, TKA_AUM_CHECKPOINT, fields, w.len, parent ? 2 : 1, 1);
}
static inline void tka_fixture_genesis(struct tka_fixture_aum *out, unsigned nkeys)
{
    tka_fixture_checkpoint(out, NULL, nkeys);
}

/* An update after parent: an AddKey of key i, a RemoveKey of key, or a NoOp signed by
 * signers. */
static inline void tka_fixture_add_key(struct tka_fixture_aum *out, const struct tka_hash *parent,
                                       unsigned i)
{
    uint8_t fields[128];
    struct cbor_w w = {fields, sizeof fields, 0, 0};
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
    tka_cbor_put_bytes(&w, parent->b, sizeof parent->b);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_KEY);
    tka_fixture_put_key(&w, i);
    tka_fixture_aum(out, TKA_AUM_ADD_KEY, fields, w.len, 2, 1);
}
static inline void tka_fixture_remove_key(struct tka_fixture_aum *out,
                                          const struct tka_hash *parent, unsigned key)
{
    uint8_t fields[80];
    struct cbor_w w = {fields, sizeof fields, 0, 0};
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
    tka_cbor_put_bytes(&w, parent->b, sizeof parent->b);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_KEY_ID);
    tka_cbor_put_bytes(&w, tka_fixture_pub[key], 32);
    tka_fixture_aum(out, TKA_AUM_REMOVE_KEY, fields, w.len, 2, 1);
}
static inline void tka_fixture_noop(struct tka_fixture_aum *out, const struct tka_hash *parent,
                                    unsigned signers)
{
    uint8_t fields[64];
    struct cbor_w w = {fields, sizeof fields, 0, 0};
    tka_cbor_put_head(&w, CBOR_UINT, TKA_AUM_CBOR_PREV_AUM_HASH);
    tka_cbor_put_bytes(&w, parent->b, sizeof parent->b);
    tka_fixture_aum(out, TKA_AUM_NOOP, fields, w.len, 1, signers);
}
#endif

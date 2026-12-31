/* Making changes as a tailnet lock key: a genesis checkpoint, signed updates from the
 * UpdateBuilder, and node key signatures (tka_build.c, tka_nks_sign.c). */
#ifndef SUBSCALE_TKA_SIGN_H
#define SUBSCALE_TKA_SIGN_H
#include "base/key.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

struct tka_store;

enum {
    TKA_NKS_DIRECT_MAX = 192 /* a direct signature with a wrapping key of up to 32 bytes */
};
/* key.NLPrivate: an ed25519 seed and its public key, which is also its KeyID. */
struct tka_signer {
    uint8_t seed[32];
    struct nl_public pub;
};
/* Keys as canonical tka.Key maps back to back, and DisablementValues as CBOR byte strings
 * back to back. */
struct tka_genesis {
    const uint8_t *keys, *disable;
    size_t keys_len, disable_len;
    unsigned nkeys, ndisable;
    uint64_t id[2];
};
/* tka.Create: the genesis checkpoint of g signed by s, into out. */
int tka_create(struct tka_aum *out, const struct tka_genesis *g, const struct tka_signer *s,
               char err[TKA_ERR_MAX]);
/* NLPrivate.SignAUM: s's signature appended to a's Signatures, after any it has. */
int tka_aum_sign(struct tka_aum *a, const struct tka_signer *s);
/* tka.UpdateBuilder. Fill signer, aum (scratch for each update) and emit, then start from a
 * state and the hash of the AUM it is at (an authority's, or an earlier one's). Each update
 * goes to emit(ctx, aum) as it is made, and parent becomes its hash. */
struct tka_builder {
    struct tka_state state;
    struct tka_hash parent;
    unsigned n;
    const struct tka_signer *signer;
    struct tka_aum *aum;
    int (*emit)(void *ctx, const struct tka_aum *a);
    void *ctx;
};
void tka_builder_start(struct tka_builder *b, const struct tka_state *s,
                       const struct tka_hash *head);
/* AddKey and RemoveKey of a canonical tka.Key map; Finalize, which adds a checkpoint when
 * the chain since the last one is long enough. Each returns 0 or an error with err set. */
int tka_builder_add_key(struct tka_builder *b, const uint8_t *key, size_t n, char err[TKA_ERR_MAX]);
int tka_builder_remove_key(struct tka_builder *b, const uint8_t *key, size_t n,
                           char err[TKA_ERR_MAX]);
int tka_builder_finalize(struct tka_builder *b, struct tka_store *s, const struct tka_hash *head,
                         char err[TKA_ERR_MAX]);
/* A NodeKeySignature to sign: SigDirect of node_key (wrap optional), SigRotation of node_key
 * wrapping nested (a MarshaledSignature) and signed by the key nested names as wrapping, or
 * SigCredential certifying wrap. node_key NULL: no Pubkey; wrap_len 0: no WrappingPubkey.
 * KeyID is the signer's for SigDirect and SigCredential. */
struct tka_nks_fields {
    uint8_t kind;
    const uint8_t *node_key, *nested, *wrap;
    size_t nested_len, wrap_len;
};
/* The signature by s serialized into out; its length, or 0 when it does not fit cap or
 * nested does not decode. A direct one fits TKA_NKS_DIRECT_MAX. */
size_t tka_nks_sign(uint8_t *out, size_t cap, const struct tka_nks_fields *f,
                    const struct tka_signer *s);
/* ResignNKS: old (a MarshaledSignature) for node_key as s, the node's tailnet lock key, into
 * out: old itself when it already signs node_key, else a SigRotation of node_key wrapping
 * old, whose rotation chain is cut to its newest 15 node keys (re-signed by s) first. Its
 * length, or 0 when old does not decode, the result does not fit cap, a chain to cut
 * names a key that is not a node key, or a re-signed link of it exceeds TKA_NKS_MAX. */
size_t tka_nks_resign(uint8_t *out, size_t cap, const struct tka_signer *s,
                      const struct node_public *node_key, const uint8_t *old, size_t old_len);
#endif

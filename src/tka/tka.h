/* tka: the Tailnet Key Authority behind tailnet lock, as /src/tailscale/tka. Authority
 * Update Messages (AUMs) form a hash chain of signed changes to the set of trusted keys; a
 * node key signature (NKS) proves a node key was signed by a trusted key.
 *
 * Everything is bounded: an authority trusts at most TKA_MAX_KEYS keys whose metadata fits
 * TKA_META_ARENA bytes, an AUM encodes in at most TKA_AUM_MAX bytes with at most TKA_MAX_SIGS
 * signatures, a store holds at most TKA_MAX_AUMS AUMs, and a signature nests at most
 * TKA_NKS_LEVELS levels. Exceeding a bound fails with its own TKA_ELIMIT_* code where the
 * reference would accept the input, and tka_limit_reason names the bound; callers fail closed
 * on it. Sans-IO except for the directory store.
 *
 * This header holds the bounds, AUMs, states and verifying node key signatures. The store is
 * tka/tka_store.h, the authority over it tka/tka_authority.h, signing tka/tka_sign.h, wrapped
 * pre-auth keys tka/tka_authkey.h, and JSON and other text forms tka/tka_json.h. */
#ifndef SUBSCALE_TKA_H
#define SUBSCALE_TKA_H
#include "base/fmt.h"
#include "base/key.h" // IWYU pragma: export
#include <stddef.h>
#include <stdint.h>

/* The bounds with a limit text are macros, so each text is built from its number. */
#define TKA_MAX_KEYS 64
#define TKA_META_ARENA 2048
#define TKA_MAX_SIGS 16
#define TKA_AUM_MAX 8192
#define TKA_MAX_AUMS 128
#define TKA_NKS_MAX 4096
#define TKA_MAX_OFFER 32
enum {
    TKA_MAX_DISABLEMENT = 32,     /* the reference's maxDisablementValues */
    TKA_NKS_LEVELS = 16,          /* the CBOR nesting limit */
    TKA_NKS_LEVEL_TEXT_MAX = 384, /* one indented level including its terminator */
    TKA_NKS_TEXT_MAX = TKA_NKS_LEVELS * (TKA_NKS_LEVEL_TEXT_MAX - 1) + 1,
    TKA_HASH_TEXT = 53 /* base32 without padding, NUL-terminated */
};
#define TKA_LIMIT_TEXT(what) "this client's limit on " what " was exceeded"
/* What tka_limit_reason names for each bound, in health and log messages. */
#define TKA_LIMIT_KEYS "trusted keys (" FMT_TEXT(TKA_MAX_KEYS) ")"
#define TKA_LIMIT_META "key metadata (" FMT_TEXT(TKA_META_ARENA) " bytes)"
#define TKA_LIMIT_AUM "AUM size (" FMT_TEXT(TKA_AUM_MAX) " bytes)"
#define TKA_LIMIT_SIGS "signatures per AUM (" FMT_TEXT(TKA_MAX_SIGS) ")"
#define TKA_LIMIT_AUMS "stored AUMs (" FMT_TEXT(TKA_MAX_AUMS) ")"
#define TKA_LIMIT_MEMORY "in-memory AUM storage"
#define TKA_LIMIT_OFFER "sync offer ancestors (" FMT_TEXT(TKA_MAX_OFFER) ")"
#define TKA_LIMIT_NKS "node key signature size (" FMT_TEXT(TKA_NKS_MAX) " bytes)"
enum tka_err {
    TKA_OK = 0,
    TKA_EINVAL = -1, /* malformed, unsigned, badly signed or inapplicable */
    TKA_ENOENT = -2, /* an AUM the store does not hold */
    TKA_ELIMIT = -3, /* a caller's own callback reported its output full; the caller names it */
    TKA_EIO = -4,
    /* Over one of the bounds above, each the TKA_LIMIT_* text of its name. */
    TKA_ELIMIT_KEYS = -16,
    TKA_ELIMIT_META = -17,
    TKA_ELIMIT_AUM = -18,
    TKA_ELIMIT_SIGS = -19,
    TKA_ELIMIT_AUMS = -20,
    TKA_ELIMIT_MEMORY = -21,
    TKA_ELIMIT_OFFER = -22,
    TKA_ELIMIT_NKS = -23
};
/* Whether rc is over a bound: one of ours, or the caller's (TKA_ELIMIT). */
static inline int tka_over_limit(int rc)
{
    return rc == TKA_ELIMIT || (rc <= TKA_ELIMIT_KEYS && rc >= TKA_ELIMIT_NKS);
}
/* AUMKind; do not reorder. */
enum tka_aum_kind {
    TKA_AUM_INVALID,
    TKA_AUM_ADD_KEY,
    TKA_AUM_REMOVE_KEY,
    TKA_AUM_NOOP,
    TKA_AUM_UPDATE_KEY,
    TKA_AUM_CHECKPOINT
};
enum tka_sig_kind {
    TKA_SIG_INVALID,
    TKA_SIG_DIRECT,
    TKA_SIG_ROTATION,
    TKA_SIG_CREDENTIAL
};
enum {
    TKA_KEY_25519 = 1
};

/* A trusted key. Its ID is its public key. meta is the canonical CBOR map of Key.Meta in
 * the state's arena (meta_len 0: none). */
struct tka_key {
    uint64_t votes;
    uint16_t meta_off, meta_len;
    uint8_t kind, pub_len;
    uint8_t pub[32];
};
/* tka.State. has_last: LastAUMHash is set. */
struct tka_state {
    struct tka_hash last;
    uint8_t has_last, nkeys, ndisable;
    uint64_t id1, id2;
    uint16_t meta_used;
    uint8_t disable_len[TKA_MAX_DISABLEMENT];
    uint8_t disable[TKA_MAX_DISABLEMENT][32];
    struct tka_key keys[TKA_MAX_KEYS];
    uint8_t meta[TKA_META_ARENA];
};
/* A slice of an AUM's canonical bytes; nil distinguishes Go's nil from an empty value. */
struct tka_span {
    uint16_t off, len;
    uint8_t nil;
};
/* A decoded AUM: its canonical bytes and views into them. present has bit k when wire key k
 * held a non-null value, which StaticValidate distinguishes from an omitted empty one. */
struct tka_aum {
    uint8_t raw[TKA_AUM_MAX];
    uint16_t len, sig_at; /* sig_at: where key 23 (Signatures) starts, or len */
    uint32_t present;
    uint8_t kind, has_votes, nsigs;
    uint64_t votes;
    struct tka_span prev, key, key_id, state, meta;
    struct tka_span sig_key[TKA_MAX_SIGS], sig[TKA_MAX_SIGS];
};
_Static_assert(TKA_AUM_MAX <= UINT16_MAX, "len, sig_at and spans hold any offset into raw");

/* The TKA_LIMIT_* text of the bound a TKA_ELIMIT_* rc names, or NULL for any other rc. */
const char *tka_limit_reason(int rc);

/* AUM.Unserialize from wire or stored bytes; 0, TKA_EINVAL, TKA_ELIMIT_SIGS or
 * TKA_ELIMIT_AUM. */
int tka_aum_load(struct tka_aum *a, const uint8_t *in, size_t n);
/* AUM.Hash and AUM.SigHash: BLAKE2s-256 of the encoding, the second without signatures. */
void tka_aum_hash(const struct tka_aum *a, struct tka_hash *out);
void tka_aum_sighash(const struct tka_aum *a, uint8_t out[32]);
/* AUM.Parent: whether a has a parent (a genesis AUM has none), and its hash in out. */
int tka_aum_parent(const struct tka_aum *a, struct tka_hash *out);
/* AUM.StaticValidate; 0, TKA_EINVAL, or TKA_ELIMIT_KEYS or TKA_ELIMIT_META for a checkpoint
 * whose State is over our bounds. */
int tka_aum_validate(const struct tka_aum *a);
/* Whether one of a's signatures names KeyID id (a co-signer's check). */
int tka_aum_signed_by(const struct tka_aum *a, const struct nl_public *id);
/* AUM.Weight: the votes of distinct trusted keys among the signatures. */
uint64_t tka_aum_weight(const struct tka_aum *a, const struct tka_state *s);

/* The index of the trusted key with this ID, or -1. */
int tka_state_key(const struct tka_state *s, const uint8_t *id, size_t len);
/* An AUM that may be applied to a state or committed to a store. Only four functions make
 * one, each named for why the AUM is trusted: tka_aum_verify (its signatures check out
 * against the state), load_committed in tka_chain.c (read back from the store, which commits
 * only verified AUMs), reread_verified in tka_chain.c (read again, with the hash of the bytes
 * verified) and self_signed in tka_build.c (an update this node just signed). No other code
 * constructs one; tools/checks/single_owner.py holds that. */
struct tka_verified {
    const struct tka_aum *a;
};
/* State.applyVerifiedAUM, in place; on failure s is unchanged. */
int tka_state_apply(struct tka_state *s, struct tka_verified v);
/* aumVerify: well-formed, chained to s unless s is a genesis state (LastAUMHash unset), and
 * signed by keys s trusts. On success out names a. */
int tka_aum_verify(const struct tka_aum *a, const struct tka_state *s, struct tka_verified *out);
/* Decodes a checkpoint's State into s with LastAUMHash unset; 0 or an error. */
int tka_aum_state(const struct tka_aum *a, struct tka_state *s);
/* A checkpoint's StateID1 and StateID2, without decoding its keys; 0 or TKA_EINVAL. */
int tka_aum_state_id(const struct tka_aum *a, uint64_t id[2]);

/* What a valid SigRotation signature says about earlier node keys. */
struct tka_rotation {
    uint8_t rotation, nprev, initial_direct, wrapping_len;
    uint8_t wrapping[32]; /* the initial signature's WrappingPubkey */
    struct node_public prev[TKA_NKS_LEVELS];
};
/* The raw 32-byte key in key.NodePublic.MarshalBinary, or NULL if invalid. */
const uint8_t *tka_node_key(const uint8_t *pub, size_t len);

/* Authority.NodeKeyAuthorizedWithDetails: whether sig (a MarshaledSignature) authorizes
 * node_key under the keys s trusts. details may be NULL. */
int tka_node_key_authorized(const struct tka_state *s, const struct node_public *node_key,
                            const uint8_t *sig, size_t n, struct tka_rotation *details);

/* What a NodeKeySignature claims before it is verified: Pubkey, the KeyID of the signature
 * that authorizes it (UnverifiedAuthorizingKeyID, has_key_id 0 when there is none) and
 * UnverifiedWrappingPublic. Fields longer than these arrays fail as invalid. */
struct tka_nks_claims {
    uint8_t pub[34], key_id[32], wrap[32];
    uint8_t pub_len, key_id_len, wrap_len, has_key_id;
};
int tka_nks_claims(const uint8_t *sig, size_t n, struct tka_nks_claims *out);
/* NodeKeySignature.String, with the reference's short keys and nested indentation. */
void tka_nks_text(char *out, size_t cap, const uint8_t *sig, size_t n);

/* The reference's error texts go to err, TKA_ERR_MAX bytes. */
enum {
    TKA_ERR_MAX = 160
};
/* Key.Kind 25519 and its 32-byte public key: a parsed tka.Key's ID; 0, or TKA_EINVAL and the
 * reference's "unknown key kind" text in err. */
int tka_key_parse_id(const uint8_t *p, size_t n, struct tka_key *k, char err[TKA_ERR_MAX]);

/* DisablementKDF: Argon2i over TKA_KDF_MEMORY bytes it maps and unmaps; 0, or TKA_EIO when the
 * memory cannot be mapped. */
enum {
    TKA_KDF_MEMORY = 16 * 1024 * 1024
};
int tka_disablement_kdf(uint8_t out[32], const uint8_t *secret, size_t n);
/* State.checkDisablement given the secret's DisablementKDF: whether derived equals one of
 * s's disablement values, compared in constant time. */
int tka_disablement_valid(const struct tka_state *s, const uint8_t derived[32]);

/* AUMHash.String and UnmarshalText: base32 without padding; 0 or TKA_EINVAL. */
void tka_hash_text(char out[TKA_HASH_TEXT], const struct tka_hash *hash);
int tka_hash_parse(struct tka_hash *out, const char *s, size_t n);
/* UnmarshalText with the reference's error text in err; 0 or TKA_EINVAL. */
int tka_hash_unmarshal(struct tka_hash *out, const char *s, size_t n, char err[TKA_ERR_MAX]);
#endif

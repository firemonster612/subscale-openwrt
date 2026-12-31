/* Private to src/tka/: the canonical-CBOR walkers the AUM, state, signature, chain and
 * store files share. */
#ifndef SUBSCALE_TKA_INTERNAL_H
#define SUBSCALE_TKA_INTERNAL_H
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_sign.h"
#include "tka/tka_store.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern const struct cbor_schema tka_aum_schema, tka_key_schema;
/* Sets a's views from its canonical bytes raw[0..len); 0 or TKA_EINVAL. */
int tka_aum_views(struct tka_aum *a);
/* Format an error and return its code (tka_build.c). */
int tka_fail(char err[TKA_ERR_MAX], int rc, const char *f, ...);
/* Changing the store (tka_store.c), for the authority functions. CommitVerifiedAUMs for one
 * AUM; the last active ancestor; PurgeAUMs of index entry i, which the index then loses: a
 * directory store marks the file purged (PurgedUnix) and keeps the AUM in it, as tka.FS
 * does, and a memory store drops it. Whether the store has room for n more AUMs of bytes in
 * all: 0, TKA_ELIMIT_AUMS or TKA_ELIMIT_MEMORY. */
int tka_store_commit(struct tka_store *s, struct tka_verified v);
int tka_store_set_ancestor(struct tka_store *s, const struct tka_hash *hash);
int tka_store_purge(struct tka_store *s, unsigned i);
int tka_store_room(const struct tka_store *s, unsigned n, size_t bytes);
/* Reads one integer map key of a canonical struct: 0, or TKA_EINVAL for anything else. */
int tka_next_pair(struct cbor_r *r, uint64_t *key);
/* Consumes the value at r: a byte or text string's payload, null as nil, or the whole
 * encoding of any other item. Offsets are relative to r->p. A value cut short, a string
 * running past the buffer, or a buffer past 16-bit offsets is not consumed and views as nil. */
struct tka_span tka_span_at(struct cbor_r *r);
/* A canonical Key map into k, with meta_off relative to p; TKA_EINVAL for a public key
 * longer than 32 bytes, which can never verify. */
int tka_key_parse(const uint8_t *p, size_t n, struct tka_key *k);
/* Key.StaticValidate's error for k, whose metadata lies at meta + k->meta_off, or NULL. */
const char *tka_key_problem(const struct tka_key *k, const uint8_t *meta, char out[64]);
/* Key.StaticValidate for k, whose metadata lies at meta + k->meta_off. */
int tka_key_valid(const struct tka_key *k, const uint8_t *meta);
/* ed25519 over a 32-byte digest; sig and pub must have their exact lengths. */
int tka_ed25519_verify(const uint8_t *sig, size_t sig_len, const uint8_t *pub, size_t pub_len,
                       const uint8_t digest[32]);
/* Walking the store's index (tka_chain.c, tka_sync.c). */
int tka_state_at(struct tka_store *s, const struct tka_hash *hash, struct tka_state *out);
/* fastForward: from state (at its last hash) along the primary chain until done(ctx, hash)
 * or a head. head gets the last hash reached. */
typedef int tka_done_fn(void *ctx, const struct tka_hash *hash);
int tka_fast_forward(struct tka_store *s, struct tka_state *state, tka_done_fn *done, void *ctx,
                     struct tka_hash *head);
/* Revocation (tka_build.c, tka_chain.c): the keys of s whose IDs r names, one bit each (0
 * when it names none s trusts), and findParentForRewrite's parent; 0 or an error. */
uint64_t tka_revoked(const struct tka_state *s, const struct tka_revoke *r);
int tka_rewrite_parent(const struct tka_authority *a, struct tka_store *s,
                       const struct tka_revoke *r, struct tka_hash *out);
#define TKA_NODE_KEY_PREFIX "np"
enum {
    TKA_NODE_KEY_PREFIX_LEN = sizeof TKA_NODE_KEY_PREFIX - 1
};

/* One NodeKeySignature in the nesting, as views into its canonical encoding; the next
 * level is its Nested. */
struct tka_nks_level {
    uint8_t kind, nested;
    struct tka_span pub, key_id, sig, wrap;
    uint16_t start, end, sig_start, sig_end;
};
struct tka_nks {
    uint8_t buf[TKA_NKS_MAX];
    struct tka_nks_level lv[TKA_NKS_LEVELS];
    unsigned n;
};
/* A MarshaledSignature parsed into s: 0, TKA_EINVAL, or TKA_ELIMIT_NKS when its canonical
 * encoding does not fit s->buf. */
int tka_nks_parse(struct tka_nks *s, const uint8_t *sig, size_t n);
/* State.staticValidateCheckpoint of a state's disablement values and keys, CBOR items back to
 * back in g (its LastAUMHash is the caller's to check): 0, or TKA_EINVAL with the reference's
 * text after pre in err; more than TKA_MAX_KEYS keys fail with TKA_ELIMIT_KEYS and our text. */
int tka_checkpoint_valid(const struct tka_genesis *g, const char *pre, char err[TKA_ERR_MAX]);
/* Decodes a checkpoint's State: 0, the decoding error (one of our limits included), or
 * TKA_EINVAL when it has a LastAUMHash; *trusted is whether it trusts key id. */
int tka_checkpoint_trusts(const struct tka_aum *a, const struct nl_public *id, bool *trusted);
/* A signing deeplink's URL as url.Parse and URL.EscapedPath split it (tka_deeplink_url.c),
 * as views into the URL: the scheme as written; the host (NULL when the scheme is not
 * tailscale); for a tailscale://sign-device URL whether url.Parse takes it (valid), and
 * then the second path component and the number of components; and the raw query. */
struct tka_link {
    const char *scheme, *host, *version, *query;
    size_t scheme_len, host_len, version_len, query_len;
    unsigned parts;
    unsigned char valid;
};
void tka_link_parse(const char *s, size_t n, struct tka_link *l);
/* Whether l's host is sign-device, the only host a signing deeplink has. */
static inline bool tka_link_signs_device(const struct tka_link *l)
{
    static const char host[] = "sign-device";
    return l->host_len == sizeof host - 1 && !memcmp(l->host, host, sizeof host - 1);
}
/* What ValidateDeeplink answers for a tailscale://sign-device URL that is not valid. */
#define TKA_DEEPLINK_MALFORMED "invalid deeplink URL"
/* url.Values.Get(key) of the raw query q[0..n) into out, which needs n bytes; its length. */
size_t tka_link_query_get(const char *q, size_t n, const char *key, char *out);
#endif

/* tka.Authority over a store: opening and bootstrapping one, informing it of updates,
 * compacting its chain, synchronizing with a remote, and a retroactive revocation. */
#ifndef SUBSCALE_TKA_AUTHORITY_H
#define SUBSCALE_TKA_AUTHORITY_H
#include "base/key.h"
#include "tka/tka.h"
#include "tka/tka_store.h" // IWYU pragma: export
#include <stddef.h>
#include <stdint.h>

/* tka.Authority: the state at head and the oldest AUM of the active chain. */
struct tka_authority {
    struct tka_hash head, oldest;
    struct tka_state state;
};
/* CompactionDefaults: keep 24 AUMs back from the head and every AUM younger than two weeks. */
enum {
    TKA_COMPACT_MIN_CHAIN = 24
};
#define TKA_COMPACT_MIN_AGE ((int64_t)14 * 24 * 3600)
/* Authority.Compact at now (Unix seconds): purges what Compact deletes and records the new
 * last active ancestor, which becomes a's oldest. 0, TKA_EINVAL when the stored chain cannot
 * be compacted (as the reference's errors), or TKA_EIO. */
int tka_compact(struct tka_authority *a, struct tka_store *s, unsigned min_chain, int64_t min_age,
                int64_t now);
/* tka.Open: the active chain of a non-empty store. */
int tka_open(struct tka_authority *a, struct tka_store *s);
/* tka.Bootstrap from a checkpoint AUM into an empty store. */
int tka_bootstrap(struct tka_authority *a, struct tka_store *s, const struct tka_aum *genesis);
/* Authority.Inform with updates oldest first: next(ctx, i, out) loads update i into out and
 * returns 1, or 0 after the last. Nothing is stored unless every update applies. */
typedef int tka_next_aum(void *ctx, unsigned i, struct tka_aum *out);
int tka_inform(struct tka_authority *a, struct tka_store *s, tka_next_aum *next, void *ctx);

/* SyncOffer: head and selected ancestors, the oldest last. */
struct tka_offer {
    struct tka_hash head;
    struct tka_hash ancestors[TKA_MAX_OFFER];
    unsigned n;
};
int tka_sync_offer(const struct tka_authority *a, struct tka_store *s, struct tka_offer *out);
/* Authority.MissingAUMs: calls each(ctx, aum) for the AUMs remote lacks, oldest first;
 * each returns nonzero when its output is full, which ends the walk with TKA_ELIMIT. */
typedef int tka_each_aum(void *ctx, const struct tka_aum *a);
int tka_missing_aums(const struct tka_authority *a, struct tka_store *s,
                     const struct tka_offer *remote, tka_each_aum *each, void *ctx);

/* MakeRetroactiveRevocation's request: KeyIDs to revoke as CBOR byte strings (or null)
 * back to back, our key's ID, and the AUM to fork from (NULL: found as findParentForRewrite
 * does, from the head back). */
struct tka_revoke {
    const uint8_t *ids;
    const struct nl_public *our;
    const struct tka_hash *fork;
    size_t ids_len;
    unsigned nids;
};
/* Authority.MakeRetroactiveRevocation, unsigned, into out: a checkpoint of a's state without
 * the revoked keys. 0, or an error with the reference's text in err. */
int tka_revocation(struct tka_aum *out, struct tka_store *s, const struct tka_authority *a,
                   const struct tka_revoke *r, char err[TKA_ERR_MAX]);
#endif

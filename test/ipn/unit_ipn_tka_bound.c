/* A sync whose updates pass the store's bound compacts and informs again only when the
 * updates extend the head, and then leaves the store the reference's apply-then-compact
 * leaves. A fork is never made room for: compacting could purge its parent, or keep less
 * than the reference keeps once the fork wins, so the sync fails closed and the store is
 * untouched until the bound no longer stands in the way. Control's RPCs are answered here
 * (--wrap: WRAP_unit_ipn_tka_bound in mk/unit.mk). */
#include "../netmap/netmap_fixture.h"
#include "../tka/tka_fixture.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka_internal.h"
#include "ipn_tka_fake.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_store.h"
#include <string.h>
#include <time.h>

enum {
    BELOW = 3,  /* a fork after this AUM of the chain, before the checkpoint */
    CP = 6,     /* the checkpoint compaction goes back to: 25 AUMs follow it */
    ABOVE = 11, /* a fork after this AUM, after the checkpoint; the chain's next has one key */
    LEN = CP + 26
};
static struct tka_store *st;
static struct tka_fixture_aum next_aum, batch[3];
static struct tka_aum aum;
static struct tka_hash chain[LEN];
static const char blocked[] = "Tailnet Lock is blocking every peer: this client's limit on ";

static int batch_update(void *ctx, unsigned i, struct tka_aum *out)
{
    if (i >= *(const unsigned *)ctx)
        return 0;
    tka_fixture_load(out, &batch[i], &(struct tka_hash){{0}});
    return 1;
}

/* A fresh store holding chain[], every AUM a month old: a 2-key genesis, then NoOps signed
 * by both keys (one key after ABOVE) and the checkpoint at CP. */
static void build(void)
{
    uint8_t *mem = st->mem;
    unsigned one = 1, cap = st->mem_cap;
    tka_fixture_genesis(&batch[0], 2);
    tka_fixture_load(&aum, &batch[0], &chain[0]);
    CHECK(!tka_store_open(st, NULL, mem, cap) && !tka_bootstrap(ipn_tka_authority(), st, &aum));
    for (unsigned i = 1; i < LEN; i++) {
        if (i == CP)
            tka_fixture_checkpoint(&batch[0], &chain[i - 1], 2);
        else
            tka_fixture_noop(&batch[0], &chain[i - 1], i == ABOVE + 1 ? 1 : 3);
        tka_fixture_load(&aum, &batch[0], &chain[i]);
        CHECK(!tka_inform(ipn_tka_authority(), st, batch_update, &one));
    }
    for (unsigned i = 0; i < st->n; i++)
        st->e[i].created = 1;
}

/* Bootstrapped by control at the genesis, as the daemon is. */
static void start(void)
{
    static const char unset[TKA_HASH_TEXT] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    tka_fixture_keys();
    ipn_tka_start();
    tka_fixture_genesis(&next_aum, 2);
    publish_peers(unset, 2);
    answer_bootstrap(&next_aum);
    answer("/machine/tka/sync/offer", "{\"Head\":\"\"}"); /* fails as for the reference */
    CHECK(ipn_tka_active() && !health_has(blocked));
}

/* Control at the last of batch[0..n), offering those AUMs on top of our head; the sync runs
 * to its end when they apply. */
static void sync_batch(unsigned n)
{
    char head[TKA_HASH_TEXT], ours[TKA_HASH_TEXT];
    struct tka_hash hash;
    tka_fixture_load(&aum, &batch[n - 1], &hash);
    tka_hash_text(head, &hash);
    tka_hash_text(ours, &ipn_tka_authority()->head);
    publish_peers(head, 2);
    answer_offer(head, ours, batch, n);
    if (pending)
        answer_head("/machine/tka/sync/send", head);
}

/* What the reference leaves: batch[0..n) applied to a copy of the store with room, then
 * compacted at the new head. */
static struct tka_store copy;
static struct tka_authority copy_auth;
static uint8_t copy_mem[32 * 1024];
static void reference_order(unsigned n)
{
    copy = *st;
    copy.mem = copy_mem;
    copy.mem_cap = sizeof copy_mem;
    memcpy(copy_mem, st->mem, st->mem_used);
    copy_auth = *ipn_tka_authority();
    CHECK(!tka_inform(&copy_auth, &copy, batch_update, &n));
    CHECK(!tka_compact(&copy_auth, &copy, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE,
                       (int64_t)time(NULL)));
}
static void same_as_reference(void)
{
    struct tka_hash ours, theirs;
    CHECK(!health_has(blocked) && tka_hash_equal(&ipn_tka_authority()->head, &copy_auth.head));
    CHECK(tka_hash_equal(&ipn_tka_authority()->oldest, &copy_auth.oldest) && st->n == copy.n);
    CHECK(!tka_store_ancestor(st, &ours) && !tka_store_ancestor(&copy, &theirs));
    CHECK(tka_hash_equal(&ours, &theirs));
    for (unsigned i = 0; i < copy.n; i++)
        CHECK(tka_store_find(st, &copy.e[i].hash) >= 0);
}

/* A fork after chain[at] signed by signers, over the bound: nothing is purged and every
 * peer is dropped. With the bound lifted, the same sync ends as the reference's. */
static void fork_at(unsigned at, unsigned signers)
{
    struct tka_hash ancestor;
    unsigned n = st->n, cap = st->mem_cap;
    tka_fixture_noop(&batch[0], &chain[at], signers);
    reference_order(1);
    st->mem_cap = st->mem_used + 16;
    sync_batch(1);
    CHECK(health_has(blocked) && health_has(TKA_LIMIT_MEMORY) && refiltered() == 0);
    CHECK(st->n == n && !tka_store_ancestor(st, &ancestor));
    CHECK(tka_hash_equal(&ancestor, &chain[0]) &&
          tka_hash_equal(&ipn_tka_authority()->oldest, &chain[0]));
    st->mem_cap = cap;
    sync_batch(1);
    same_as_reference();
}

/* NoOps on our head over the bound: compacting at our head makes room, and the store ends
 * as the reference's, back to the checkpoint. */
static void extends_head(void)
{
    struct tka_hash parent;
    unsigned cap = st->mem_cap;
    parent = ipn_tka_authority()->head;
    for (unsigned i = 0; i < 3; i++) {
        tka_fixture_noop(&batch[i], &parent, 3);
        tka_fixture_load(&aum, &batch[i], &parent);
    }
    reference_order(3);
    st->mem_cap = st->mem_used + 16;
    sync_batch(3);
    st->mem_cap = cap;
    same_as_reference();
    CHECK(tka_hash_equal(&ipn_tka_authority()->head, &parent) &&
          tka_hash_equal(&ipn_tka_authority()->oldest, &chain[CP]));
    CHECK(st->n == LEN - CP + 3);
}

int main(void)
{
    st = ipn_tka_store();
    start();
    /* Compacting first would purge the fork's parent: the fork could never apply. */
    build();
    fork_at(BELOW, 1);
    CHECK(tka_hash_equal(&ipn_tka_authority()->head, &chain[LEN - 1])); /* the fork lost */
    /* The fork wins, and the reference compacts at its head, keeping the whole chain;
     * compacting first would have purged before the checkpoint. */
    build();
    fork_at(ABOVE, 3);
    CHECK(!tka_hash_equal(&ipn_tka_authority()->head, &chain[LEN - 1]) && st->n == LEN + 1);
    build();
    extends_head();
    return 0;
}

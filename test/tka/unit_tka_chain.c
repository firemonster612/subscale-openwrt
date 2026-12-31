/* Fork resolution (pickNextAUM: most signature weight, then a RemoveKey, then the lowest
 * hash), storing only the bytes Inform verified, and the AUMs a remote is missing
 * (MissingAUMs), on a memory store. */
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_store.h"
#include "tka_fixture.h"
#include <string.h>

static uint8_t mem[64 * 1024];
static struct tka_store store;
static struct tka_authority authority;
static struct tka_aum aum;
static struct tka_fixture_aum built, batch[2];

static int next_of_batch(void *ctx, unsigned i, struct tka_aum *out)
{
    struct tka_hash hash;
    if (i >= *(unsigned *)ctx)
        return 0;
    tka_fixture_load(out, &batch[i], &hash);
    return 1;
}
/* Informs the authority of batch[0] and batch[1], two children of one parent. */
static void inform_fork(void)
{
    unsigned n = 2;
    CHECK(!tka_inform(&authority, &store, next_of_batch, &n));
}

static unsigned reads;
/* Update 0 as batch[0] on its first read and as batch[1] after. */
static int next_changing(void *ctx, unsigned i, struct tka_aum *out)
{
    struct tka_hash hash;
    (void)ctx;
    if (i)
        return 0;
    tka_fixture_load(out, &batch[reads++ ? 1 : 0], &hash);
    return 1;
}

static unsigned emitted;
static struct tka_hash first_emitted;
static int count(void *ctx, const struct tka_aum *a)
{
    (void)ctx;
    if (!emitted++)
        tka_aum_hash(a, &first_emitted);
    return 0;
}

int main(void)
{
    struct tka_hash genesis, heavy, low, high, removal;
    tka_fixture_keys();
    tka_fixture_genesis(&built, 2);
    tka_fixture_load(&aum, &built, &genesis);
    CHECK(!tka_store_open(&store, NULL, mem, sizeof mem));
    CHECK(!tka_bootstrap(&authority, &store, &aum));

    /* Two votes beat one, whichever comes first. */
    tka_fixture_noop(&batch[0], &genesis, 1);
    tka_fixture_noop(&batch[1], &genesis, 3);
    tka_fixture_load(&aum, &batch[1], &heavy);
    inform_fork();
    CHECK(tka_hash_equal(&authority.head, &heavy));

    /* Equal weight: the lower hash. */
    tka_fixture_noop(&batch[0], &heavy, 1);
    tka_fixture_noop(&batch[1], &heavy, 2);
    tka_fixture_load(&aum, &batch[0], &low);
    tka_fixture_load(&aum, &batch[1], &high);
    if (memcmp(low.b, high.b, sizeof low.b) > 0) {
        struct tka_hash swap = low;
        low = high;
        high = swap;
    }
    inform_fork();
    CHECK(tka_hash_equal(&authority.head, &low));

    /* Equal weight: a RemoveKey beats any hash. */
    tka_fixture_noop(&batch[0], &low, 1);
    tka_fixture_remove_key(&batch[1], &low, 1);
    tka_fixture_load(&aum, &batch[1], &removal);
    inform_fork();
    CHECK(tka_hash_equal(&authority.head, &removal) && authority.state.nkeys == 1);

    /* An update that reads back other than the one verified is not stored. */
    unsigned stored = tka_store_count(&store);
    tka_fixture_noop(&batch[0], &removal, 1);
    tka_fixture_noop(&batch[1], &removal, 0);
    CHECK(tka_inform(&authority, &store, next_changing, NULL) == TKA_EINVAL);
    CHECK(tka_store_count(&store) == stored && tka_hash_equal(&authority.head, &removal));

    /* A remote at genesis misses the three AUMs of our chain, oldest first. */
    struct tka_offer remote = {.head = genesis, .ancestors = {genesis}, .n = 1};
    CHECK(!tka_missing_aums(&authority, &store, &remote, count, NULL));
    CHECK(emitted == 3 && tka_hash_equal(&first_emitted, &heavy));
    /* One at our head misses nothing; one sharing no AUM with us cannot be helped. */
    emitted = 0;
    remote.head = authority.head;
    CHECK(!tka_missing_aums(&authority, &store, &remote, count, NULL) && !emitted);
    memset(&remote, 0, sizeof remote);
    remote.head.b[0] = 1;
    remote.n = 1;
    CHECK(tka_missing_aums(&authority, &store, &remote, count, NULL) == TKA_EINVAL);
    return 0;
}

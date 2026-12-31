/* Compaction on a directory store: purged AUMs stay as files marked PurgedUnix with the AUM
 * kept, as tka.FS leaves them; the store reopens at the same head with the new last active
 * ancestor and indexes only live AUMs; commit times come from CreatedUnix, else the mtime.
 * A purge pass stopped after any of its writes leaves a store that opens at the same head,
 * and one the reference's unordered pass left unopenable is finished on opening. */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "base/fmt.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include "tka_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum {
    CHAIN = 40,   /* the genesis and 39 updates */
    OLD_CP = 8,   /* a checkpoint further back than compaction keeps */
    KEPT_CP = 14, /* the newest old checkpoint more than TKA_COMPACT_MIN_CHAIN from the head */
    FORK_AT = 3,  /* a losing fork of FORK AUMs after AUM FORK_AT, purged with it */
    FORK = 2
};
static struct tka_fixture_aum built;
static struct tka_aum aum;
static struct tka_authority authority, reopened;
static struct tka_store store, again;
static struct tka_hash hashes[CHAIN], fork_hashes[FORK];

/* atomic_file_write's rename, which fails with ENOSPC on call fail_rename (0: never). */
static unsigned renames, fail_rename;
int renameat(int from_fd, const char *from, int to_fd, const char *to)
{
    if (fail_rename && ++renames == fail_rename) {
        errno = ENOSPC;
        return -1;
    }
    return (int)syscall(SYS_renameat2, from_fd, from, to_fd, to, 0);
}

static int one_update(void *ctx, unsigned i, struct tka_aum *out)
{
    (void)ctx;
    if (i)
        return 0;
    *out = aum;
    return 1;
}

/* The file of AUM i and its first bytes: an fsHashInfo map and its pair count. */
static size_t read_info(const char *dir, unsigned i, uint8_t *buf, size_t cap, char *path)
{
    char text[TKA_HASH_TEXT];
    tka_hash_text(text, &hashes[i]);
    fmt(path, 600, "%s/%.*s/%s", dir, 2, text, text);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, cap);
    close(fd);
    CHECK(n > 0);
    return (size_t)n;
}

/* Whether the fsHashInfo in buf[0..n) has PurgedUnix (key 4) after its AUM. */
static int purged(const uint8_t *buf, size_t n)
{
    struct tka_aum stored;
    struct cbor_r r = {buf, n, 0};
    uint8_t major;
    uint64_t v;
    CHECK(!tka_cbor_head(&r, &major, &v) && major == CBOR_MAP);
    unsigned pairs = (unsigned)v;
    CHECK(!tka_cbor_head(&r, &major, &v) && major == CBOR_UINT && v == 2);
    size_t at = r.pos;
    CHECK(!tka_cbor_skip(&r, 2) && !tka_aum_load(&stored, buf + at, r.pos - at));
    for (unsigned k = 1; k < pairs; k++) {
        CHECK(!tka_cbor_head(&r, &major, &v) && major == CBOR_UINT);
        if (v == 4)
            return 1;
        CHECK(!tka_cbor_skip(&r, 2));
    }
    return 0;
}

/* The chain, signed by both keys, and with fork the losing fork signed by one. */
static void build_chain(const char *dir, int fork)
{
    tka_fixture_genesis(&built, 2);
    tka_fixture_load(&aum, &built, &hashes[0]);
    CHECK(!tka_store_open(&store, dir, NULL, 0) && !tka_bootstrap(&authority, &store, &aum));
    for (unsigned i = 1; i < CHAIN; i++) {
        if (i == OLD_CP || i == KEPT_CP)
            tka_fixture_checkpoint(&built, &hashes[i - 1], 2);
        else
            tka_fixture_noop(&built, &hashes[i - 1], 3);
        tka_fixture_load(&aum, &built, &hashes[i]);
        CHECK(!tka_inform(&authority, &store, one_update, NULL));
    }
    for (unsigned i = 0; fork && i < FORK; i++) {
        tka_fixture_noop(&built, i ? &fork_hashes[i - 1] : &hashes[FORK_AT], 1);
        tka_fixture_load(&aum, &built, &fork_hashes[i]);
        CHECK(!tka_inform(&authority, &store, one_update, NULL));
    }
    CHECK(store.n == CHAIN + (fork ? FORK : 0));
    CHECK(tka_hash_equal(&authority.head, &hashes[CHAIN - 1]));
}

/* Every indexed AUM committed a month before now. */
static void backdate(struct tka_store *s, int64_t now)
{
    for (unsigned i = 0; i < s->n; i++)
        s->e[i].created = (uint32_t)(now - 30 * 86400);
}

/* dir reopened into again and reopened: the head and state of authority, and its oldest. */
static void reopens_same(const char *dir)
{
    CHECK(!tka_store_open(&again, dir, NULL, 0) && !tka_open(&reopened, &again));
    CHECK(tka_hash_equal(&reopened.head, &authority.head));
    CHECK(tka_hash_equal(&reopened.state.last, &authority.state.last));
    CHECK(reopened.state.nkeys == authority.state.nkeys && reopened.state.nkeys == 2);
    CHECK(tka_hash_equal(&reopened.oldest, &authority.oldest));
}

/* A compaction of again from a month on completes: back to KEPT_CP, opening at the head. */
static void completes(const char *dir, int64_t now)
{
    backdate(&again, now);
    CHECK(!tka_compact(&reopened, &again, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE, now));
    CHECK(again.n == CHAIN - KEPT_CP && tka_hash_equal(&reopened.oldest, &hashes[KEPT_CP]));
    CHECK(!tka_store_open(&again, dir, NULL, 0) && again.n == CHAIN - KEPT_CP);
    CHECK(!tka_open(&reopened, &again) && tka_hash_equal(&reopened.head, &authority.head));
}

/* The pass fails at each of its writes in turn (last_active_ancestor, then one per purged
 * AUM), as a full disk or a kill there would stop it: what memory holds is what the
 * directory holds, it opens at the same head and state, and a later compaction completes. */
static void interrupted(const char *base)
{
    char dir[512];
    int64_t now = (int64_t)time(NULL);
    for (unsigned k = 1;; k++) {
        fmt(dir, sizeof dir, "%s/cut%u", base, k);
        build_chain(dir, 1); /* reopened: the index in directory order, as on a restart */
        CHECK(!tka_store_open(&store, dir, NULL, 0) && !tka_open(&authority, &store));
        backdate(&store, now);
        renames = 0;
        fail_rename = k;
        int rc = tka_compact(&authority, &store, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE, now);
        fail_rename = 0;
        if (!rc) { /* no write left to fail: every prefix was tried */
            CHECK(k == 2 + KEPT_CP + FORK && store.n == CHAIN - KEPT_CP);
            CHECK(!tka_store_remove_all(&store));
            return;
        }
        CHECK(rc == TKA_EIO);
        for (unsigned i = 0; i < store.n; i++) { /* only the target can have lost its parent */
            const struct tka_entry *e = &store.e[i];
            CHECK(!e->has_parent || tka_store_find(&store, &e->parent) >= 0 ||
                  tka_hash_equal(&e->hash, &hashes[KEPT_CP]));
        }
        reopens_same(dir);
        CHECK(again.n == store.n);
        completes(dir, now);
        CHECK(!tka_store_remove_all(&again));
    }
}

/* The reference purged AUM 5 of the chain below KEPT_CP and stopped: its Open fails there.
 * Opening finishes the pass back from KEPT_CP and opens at the same head. */
static void unordered(const char *base)
{
    char dir[512];
    int64_t now = (int64_t)time(NULL);
    fmt(dir, sizeof dir, "%s/unordered", base);
    build_chain(dir, 1);
    CHECK(!tka_store_set_ancestor(&store, &hashes[KEPT_CP]));
    CHECK(!tka_store_purge(&store, (unsigned)tka_store_find(&store, &hashes[5])));
    authority.oldest = hashes[KEPT_CP];
    reopens_same(dir);
    for (unsigned i = 0; i < CHAIN; i++) /* 6 to KEPT_CP - 1 purged, 0 to 4 left to compaction */
        CHECK((tka_store_find(&again, &hashes[i]) < 0) == (i > 4 && i < KEPT_CP));
    completes(dir, now);
    CHECK(!tka_store_remove_all(&again));
}

/* Every AUM committed a month ago: everything before KEPT_CP goes. */
static void compact_old(const char *dir)
{
    char path[600];
    uint8_t buf[TKA_AUM_MAX + 64];
    struct tka_hash got;
    int64_t now = (int64_t)time(NULL);
    backdate(&store, now);
    CHECK(!tka_compact(&authority, &store, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE, now));
    CHECK(store.n == CHAIN - KEPT_CP && tka_hash_equal(&authority.oldest, &hashes[KEPT_CP]));
    CHECK(!tka_store_ancestor(&store, &got) && tka_hash_equal(&got, &hashes[KEPT_CP]));
    for (unsigned i = 0; i < CHAIN; i++) {
        size_t n = read_info(dir, i, buf, sizeof buf, path);
        CHECK(purged(buf, n) == (i < KEPT_CP));
        CHECK((tka_store_find(&store, &hashes[i]) >= 0) == (i >= KEPT_CP));
    }
    struct tka_offer offer;
    CHECK(!tka_sync_offer(&authority, &store, &offer));
    CHECK(tka_hash_equal(&offer.ancestors[offer.n - 1], &hashes[KEPT_CP]));

    /* Reopened: only live AUMs, the same head, the chain from the new ancestor. */
    CHECK(!tka_store_open(&store, dir, NULL, 0) && store.n == CHAIN - KEPT_CP);
    CHECK(!tka_open(&reopened, &store) && tka_hash_equal(&reopened.head, &authority.head));
    CHECK(tka_hash_equal(&reopened.oldest, &hashes[KEPT_CP]));
    /* The files say the AUMs are recent, so the kept checkpoint is young and the reference
     * looks past it for a target, to a parent that is gone: it fails, changing nothing. */
    CHECK(tka_compact(&reopened, &store, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE, now) ==
          TKA_EINVAL);
    CHECK(store.n == CHAIN - KEPT_CP);
    /* As old as before, there is nothing more to purge. */
    backdate(&store, now);
    CHECK(!tka_compact(&reopened, &store, TKA_COMPACT_MIN_CHAIN, TKA_COMPACT_MIN_AGE, now));
    CHECK(store.n == CHAIN - KEPT_CP && tka_hash_equal(&reopened.oldest, &hashes[KEPT_CP]));
}

/* A file without CreatedUnix, as older clients wrote: its mtime is the commit time. */
static void mtime_commit_time(const char *dir)
{
    char path[600];
    uint8_t buf[TKA_AUM_MAX + 64];
    size_t n = read_info(dir, CHAIN - 1, buf, sizeof buf, path);
    struct cbor_r r = {buf, n, 0};
    uint8_t major;
    uint64_t v;
    CHECK(!tka_cbor_head(&r, &major, &v) && v == 2 && !tka_cbor_head(&r, &major, &v));
    size_t at = r.pos;
    CHECK(!tka_cbor_skip(&r, 2));
    uint8_t file[TKA_AUM_MAX + 8] = {0xa1, 0x02};
    memcpy(file + 2, buf + at, r.pos - at);
    int fd = open(path, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0 && write(fd, file, r.pos - at + 2) == (ssize_t)(r.pos - at + 2));
    close(fd);
    struct timeval old[2] = {{1000000, 0}, {1000000, 0}};
    CHECK(!utimes(path, old));
    CHECK(!tka_store_open(&store, dir, NULL, 0));
    int i = tka_store_find(&store, &hashes[CHAIN - 1]);
    CHECK(i >= 0 && store.e[i].created == 1000000);
}

int main(void)
{
    char dir[512];
    tka_fixture_keys();
    scratch_dir(dir, sizeof dir, "unit_tka_compact");
    interrupted(dir);
    unordered(dir);
    build_chain(dir, 0);
    compact_old(dir);
    mtime_commit_time(dir);
    return 0;
}

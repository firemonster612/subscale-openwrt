/* The directory store keeps the reference's layout, reopens to the same authority, holds no
 * more AUMs than it can index, and after a failed removal indexes what is left. */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include "tka/tka_testing.h"
#include "tka_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct tka_fixture_aum built;
static struct tka_aum aum;
static struct tka_authority authority, reopened;
static struct tka_store store, other;
static const char *busy; /* unlink fails with EBUSY for this path */

int __real_unlink(const char *path);
int __wrap_unlink(const char *path);
int __wrap_unlink(const char *path)
{
    if (busy && !strcmp(path, busy)) {
        errno = EBUSY;
        return -1;
    }
    return __real_unlink(path);
}
WRAP_STUB(unlink);

/* A NoOp AUM into aum whose parent is i. */
static void noop(unsigned i)
{
    struct tka_hash parent = {{(uint8_t)i, (uint8_t)(i >> 8)}}, hash;
    tka_fixture_noop(&built, &parent, 1);
    tka_fixture_load(&aum, &built, &hash);
}

/* Whether the AUM in aum has a file in the store at dir. */
static int stored(const char *dir)
{
    char path[600], text[TKA_HASH_TEXT];
    struct tka_hash hash;
    struct stat st;
    tka_aum_hash(&aum, &hash);
    tka_hash_text(text, &hash);
    fmt(path, sizeof path, "%s/%.*s/%s", dir, 2, text, text);
    return stat(path, &st) == 0;
}

/* One AUM past TKA_MAX_AUMS is refused before it is written; a directory that holds more
 * anyway, as one written by another client can, does not open. */
static void full_store(const char *dir)
{
    CHECK(!tka_store_open(&store, dir, NULL, 0) && !tka_store_open(&other, dir, NULL, 0));
    for (unsigned i = 0; i < TKA_MAX_AUMS; i++) {
        noop(i);
        CHECK(!tka_store_commit(&store, tka_test_verified(&aum)));
    }
    noop(0);
    /* Rewriting a stored AUM needs no room. */
    CHECK(!tka_store_commit(&store, tka_test_verified(&aum)));
    noop(TKA_MAX_AUMS);
    CHECK(tka_store_commit(&store, tka_test_verified(&aum)) == TKA_ELIMIT_AUMS && !stored(dir));
    CHECK(!strcmp(tka_limit_reason(TKA_ELIMIT_AUMS), TKA_LIMIT_AUMS) && store.n == TKA_MAX_AUMS);
    CHECK(!tka_store_commit(&other, tka_test_verified(&aum)) && stored(dir));
    CHECK(tka_store_open(&store, dir, NULL, 0) == TKA_ELIMIT_AUMS);
}

static int one_update(void *ctx, unsigned i, struct tka_aum *out)
{
    (void)ctx;
    if (i)
        return 0;
    *out = aum;
    return 1;
}

static void file_size_limit(const char *dir)
{
    enum {
        FILE_MAX = TKA_AUM_MAX + 32 /* tka_store.c's fsHashInfo file limit */
    };
    static uint8_t file[FILE_MAX];
    char path[600], text[TKA_HASH_TEXT];
    struct tka_hash hash;
    noop(0);
    CHECK(!tka_store_open(&store, dir, NULL, 0) &&
          !tka_store_commit(&store, tka_test_verified(&aum)));
    tka_aum_hash(&aum, &hash);
    tka_hash_text(text, &hash);
    fmt(path, sizeof path, "%s/%.*s/%s", dir, 2, text, text);

    /* Pad a valid fsHashInfo to the limit with an ignored byte-string field. */
    struct cbor_w w = {file, sizeof file, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP, 2);
    tka_cbor_put_head(&w, CBOR_UINT, 2);
    tka_cbor_put_raw(&w, aum.raw, aum.len);
    tka_cbor_put_head(&w, CBOR_UINT, 32);
    tka_cbor_put_head(&w, CBOR_BYTES, sizeof file - w.len - 3);
    CHECK(!w.overflow);
    int fd = open(path, O_RDWR | O_TRUNC);
    CHECK(fd >= 0 && write(fd, file, sizeof file) == sizeof file);
    CHECK(!tka_store_get(&store, &hash, &aum));
    CHECK(!ftruncate(fd, FILE_MAX + 1));
    CHECK(tka_store_get(&store, &hash, &aum) == TKA_EIO && errno == EFBIG);
    CHECK(!ftruncate(fd, 2 * FILE_MAX));
    CHECK(tka_store_get(&store, &hash, &aum) == TKA_EIO && errno == EFBIG);
    CHECK(!close(fd));
}

/* A removal that leaves an AUM file on disk fails, and the index holds that AUM, as tka.FS
 * re-reads it; a later removal empties both. */
static void remove_fails(const char *dir)
{
    char path[600], text[TKA_HASH_TEXT];
    struct tka_hash genesis, update;
    tka_fixture_genesis(&built, 1);
    tka_fixture_load(&aum, &built, &genesis);
    CHECK(!tka_store_open(&store, dir, NULL, 0) && !tka_bootstrap(&authority, &store, &aum));
    tka_fixture_add_key(&built, &genesis, 1);
    tka_fixture_load(&aum, &built, &update);
    CHECK(!tka_inform(&authority, &store, one_update, NULL) && tka_store_count(&store) == 2);
    tka_hash_text(text, &genesis);
    fmt(path, sizeof path, "%s/%.*s/%s", dir, 2, text, text);
    busy = path;
    CHECK(tka_store_remove_all(&store) == TKA_EIO);
    busy = NULL;
    CHECK(tka_store_count(&store) == 1 && tka_store_find(&store, &update) < 0);
    CHECK(!tka_store_get(&store, &genesis, &aum));
    CHECK(!tka_store_remove_all(&store) && !tka_store_count(&store));
}

int main(void)
{
    char dir[512], path[600], text[TKA_HASH_TEXT];
    struct tka_hash hash;
    uint8_t buf[64];
    tka_fixture_keys();
    scratch_dir(dir, sizeof dir, "unit_tka");
    fmt(path, sizeof path, "%s/tka-profiles/p1", dir);

    tka_fixture_genesis(&built, 1);
    tka_fixture_load(&aum, &built, &hash);
    CHECK(!tka_store_open(&store, path, NULL, 0) && !tka_bootstrap(&authority, &store, &aum));
    CHECK(tka_hash_equal(&authority.head, &hash) && authority.state.nkeys == 1);
    /* <dir>/<two base32 characters>/<base32 hash>, holding fsHashInfo{2: AUM, 3: created}. */
    tka_hash_text(text, &hash);
    fmt(path, sizeof path, "%s/tka-profiles/p1/%.*s/%s", dir, 2, text, text);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, 2) == 2 && buf[0] == 0xa2 && buf[1] == 0x02);
    close(fd);
    fmt(path, sizeof path, "%s/tka-profiles/p1/last_active_ancestor", dir);
    fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, 64) == 32 && !memcmp(buf, hash.b, 32));
    close(fd);
    /* Directories are made with their parents at 0755 less the umask; a file in the way fails. */
    mode_t mask = umask(0);
    umask(mask);
    struct stat st;
    fmt(path, sizeof path, "%s/tka-profiles", dir);
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == (0755 & ~mask));
    fmt(path, sizeof path, "%s/tka-profiles/p1", dir);
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == (0755 & ~mask));
    fmt(path, sizeof path, "%s/tka-profiles/p1/%.*s", dir, 2, text);
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == (0755 & ~mask));
    fmt(path, sizeof path, "%s/tka-profiles/p1/last_active_ancestor/p2", dir);
    CHECK(tka_store_open(&other, path, NULL, 0) == TKA_EIO);

    tka_fixture_add_key(&built, &hash, 1);
    tka_fixture_load(&aum, &built, &hash);
    CHECK(!tka_inform(&authority, &store, one_update, NULL));
    CHECK(tka_hash_equal(&authority.head, &hash) && authority.state.nkeys == 2);
    CHECK(tka_state_key(&authority.state, tka_fixture_pub[1], 32) == 1);

    /* A partly written file is not an AUM; reopening finds the same head and keys. */
    fmt(path, sizeof path, "%s/tka-profiles/p1/%.*s/.tmp123", dir, 2, text);
    fd = open(path, O_WRONLY | O_CREAT, 0644);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);
    fmt(path, sizeof path, "%s/tka-profiles/p1", dir);
    CHECK(!tka_store_open(&store, path, NULL, 0) && store.n == 2);
    CHECK(!tka_open(&reopened, &store));
    CHECK(tka_hash_equal(&reopened.head, &hash) && reopened.state.nkeys == 2);

    struct tka_offer offer;
    CHECK(!tka_sync_offer(&reopened, &store, &offer) && offer.n == 1);
    CHECK(tka_store_get(&store, &(struct tka_hash){{0}}, &aum) == TKA_ENOENT);

    fmt(path, sizeof path, "%s/tka-profiles/file-limit", dir);
    file_size_limit(path);
    fmt(path, sizeof path, "%s/tka-profiles/full", dir);
    full_store(path);
    fmt(path, sizeof path, "%s/tka-profiles/remove", dir);
    remove_fails(path);

    /* A memory store with room for the genesis only takes no part of a batch. */
    static uint8_t mem[TKA_AUM_MAX];
    tka_fixture_genesis(&built, 1);
    tka_fixture_load(&aum, &built, &hash);
    CHECK(!tka_store_open(&store, NULL, mem, aum.len) && !tka_bootstrap(&authority, &store, &aum));
    tka_fixture_add_key(&built, &hash, 1);
    tka_fixture_load(&aum, &built, &(struct tka_hash){{0}});
    CHECK(tka_inform(&authority, &store, one_update, NULL) == TKA_ELIMIT_MEMORY);
    CHECK(!strcmp(tka_limit_reason(TKA_ELIMIT_MEMORY), TKA_LIMIT_MEMORY) && store.n == 1);
    CHECK(tka_hash_equal(&authority.head, &hash) && authority.state.nkeys == 1);
    return 0;
}

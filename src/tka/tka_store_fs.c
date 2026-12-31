#define _GNU_SOURCE
/* AUM storage on disk, as tka.FS (tailchonk.go). A directory holds one fsHashInfo CBOR
 * file per AUM at <dir>/<first two base32 characters>/<base32 hash>, and the 32-byte
 * last_active_ancestor, so a state directory moves between the reference and us.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/atomic_file.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_store.h"
#include "tka/tka_store_internal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum {
    FILE_MAX = TKA_AUM_MAX + 32, /* fsHashInfo: the AUM and two integers */
    STORE_PATH_SIZE = 512        /* a path under the store directory, with its NUL */
};
static uint8_t file_buf[FILE_MAX];

/* The prefix directory an AUM's file lives in: its hash's first two base32 characters. */
static int prefix_path(const struct tka_store *s, char out[STORE_PATH_SIZE],
                       const struct tka_hash *hash)
{
    char text[TKA_HASH_TEXT];
    tka_hash_text(text, hash);
    return fmt(out, STORE_PATH_SIZE, "%s/%.*s", s->dir, 2, text) < STORE_PATH_SIZE ? 0 : -1;
}

/* An AUM's file, named for its hash in its prefix directory. */
static int aum_path(const struct tka_store *s, char out[STORE_PATH_SIZE],
                    const struct tka_hash *hash)
{
    char text[TKA_HASH_TEXT];
    tka_hash_text(text, hash);
    return fmt(out, STORE_PATH_SIZE, "%s/%.*s/%s", s->dir, 2, text, text) < STORE_PATH_SIZE ? 0
                                                                                            : -1;
}

static int ancestor_path(const struct tka_store *s, char out[STORE_PATH_SIZE])
{
    return fmt(out, STORE_PATH_SIZE, "%s/last_active_ancestor", s->dir) < STORE_PATH_SIZE ? 0 : -1;
}

/* Reads a whole small file into file_buf; its length, or -1. */
static ssize_t read_file(const char *path, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t n = 0;
    for (;;) {
        uint8_t extra; /* a full buffer probes one byte here to tell a longer file */
        ssize_t got = read(fd, n < cap ? file_buf + n : &extra, n < cap ? cap - n : 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            close(fd);
            return got < 0 ? -1 : (ssize_t)n;
        }
        n += (size_t)got;
        if (n > cap) {
            close(fd);
            errno = EFBIG;
            return -1;
        }
    }
}

enum fs_cbor_key {
    FS_CBOR_AUM = 2,
    FS_CBOR_CREATED_UNIX,
    FS_CBOR_PURGED_UNIX
};

/* The removed Children field and other unknown keys are skipped. Sets *aum and *aum_len (0 for nil). */
struct info {
    const uint8_t *aum;
    size_t aum_len;
    int64_t created, purged;
};
static int parse_info(const uint8_t *p, size_t n, struct info *out)
{
    struct cbor_r r = {p, n, 0};
    uint8_t major;
    uint64_t pairs, key, v;
    unsigned seen = 0;
    *out = (struct info){0};
    if (tka_cbor_head(&r, &major, &pairs) || major != CBOR_MAP || pairs > 1024)
        return -1;
    for (uint64_t i = 0; i < pairs; i++) {
        if (tka_cbor_head(&r, &major, &key) || major != CBOR_UINT || (key < 8 && (seen >> key & 1)))
            return -1;
        seen |= key < 8 ? 1u << key : 0;
        size_t at = r.pos;
        if (key == FS_CBOR_AUM && !tka_cbor_null(&r)) {
            if (tka_cbor_skip(&r, 2))
                return -1;
            out->aum = p + at;
            out->aum_len = r.pos - at;
        } else if ((key == FS_CBOR_CREATED_UNIX || key == FS_CBOR_PURGED_UNIX) &&
                   !tka_cbor_null(&r)) {
            if (tka_cbor_head(&r, &major, &v) || (major != CBOR_UINT && major != CBOR_NEGINT) ||
                v > INT64_MAX)
                return -1;
            int64_t t = major == CBOR_UINT ? (int64_t)v : -1 - (int64_t)v;
            *(key == FS_CBOR_CREATED_UNIX ? &out->created : &out->purged) = t;
        } else if (key != FS_CBOR_AUM && key != FS_CBOR_CREATED_UNIX &&
                   key != FS_CBOR_PURGED_UNIX && tka_cbor_skip(&r, 2))
            return -1;
    }
    return r.pos == n ? 0 : -1;
}

/* The AUM stored at path, checked against its file name; TKA_ENOENT for none or purged. */
static int load_file(const char *path, const struct tka_hash *hash, struct tka_aum *a,
                     struct info *info)
{
    ssize_t n = read_file(path, FILE_MAX);
    if (n < 0)
        return errno == ENOENT ? TKA_ENOENT : TKA_EIO;
    if (parse_info(file_buf, (size_t)n, info))
        return TKA_EINVAL;
    if (!info->aum || info->purged > 0)
        return TKA_ENOENT;
    int rc = tka_aum_load(a, info->aum, info->aum_len);
    struct tka_hash got;
    if (!rc) {
        tka_aum_hash(a, &got);
        rc = tka_hash_equal(&got, hash) ? 0 : TKA_EINVAL;
    }
    return rc;
}

/* FS.CommitTime: CreatedUnix, else (an AUM older clients wrote) the file's mtime, else 0. */
static uint32_t commit_time(int64_t created, const char *path)
{
    struct stat st;
    if (created <= 0)
        created = path && !stat(path, &st) ? (int64_t)st.st_mtime : 0;
    return tka_store_time(created);
}

/* scanHashes: every non-purged AUM under the prefix directories. */
static int scan_prefix(struct tka_store *s, const char *dir)
{
    DIR *d = opendir(dir);
    if (!d)
        return errno == ENOTDIR ? 0 : TKA_EIO;
    int rc = 0;
    struct dirent *f;
    struct tka_aum aum;
    while (!rc && (f = readdir(d))) {
        struct tka_hash hash;
        char path[STORE_PATH_SIZE];
        struct info info;
        if (tka_hash_parse(&hash, f->d_name, strlen(f->d_name)))
            continue; /* temporary files and other names that are not AUM hashes */
        if (fmt(path, sizeof path, "%s/%s", dir, f->d_name) >= sizeof path) {
            rc = TKA_EIO;
            break;
        }
        rc = load_file(path, &hash, &aum, &info);
        if (!rc)
            rc = tka_store_index_add(s, &aum, &hash, commit_time(info.created, path));
        else if (rc == TKA_ENOENT)
            rc = 0;
    }
    closedir(d);
    return rc;
}

/* The index entry of the parent of entry i, or -1. */
static int parent_of(const struct tka_store *s, int i)
{
    return s->e[i].has_parent ? tka_store_find(s, &s->e[i].parent) : -1;
}

/* A compaction writes last_active_ancestor, a checkpoint, and then purges what lies before
 * it. The reference's pass goes in map order (ours deepest first, see tka_compact.c), so
 * one stopped by a kill or a failed write can leave the chain back from that checkpoint
 * ending at an AUM that is not a checkpoint and whose parent is gone: no state can be
 * computed there, and the reference's Open fails on every start. Every AUM on that chain
 * was being purged, and the checkpoint carries the state, so the pass is finished here,
 * the checkpoint's parent first: opening then starts at the checkpoint, as it does after a
 * pass that completed, at the same head and state. Other leftovers wait for compaction. */
static int finish_purge(struct tka_store *s)
{
    struct tka_hash hint, next;
    int at = !tka_store_ancestor(s, &hint) ? tka_store_find(s, &hint) : -1, end = at, p;
    if (at < 0 || s->e[at].kind != TKA_AUM_CHECKPOINT)
        return 0;
    for (unsigned n = 0; n < s->n && (p = parent_of(s, end)) >= 0; n++)
        end = p;
    if (end == at || !s->e[end].has_parent || s->e[end].kind == TKA_AUM_CHECKPOINT)
        return 0; /* the chain opens */
    for (p = parent_of(s, at); p >= 0;) {
        int more = s->e[p].has_parent;
        next = s->e[p].parent;
        int rc = tka_store_purge(s, (unsigned)p);
        if (rc)
            return rc;
        p = more ? tka_store_find(s, &next) : -1;
    }
    return 0;
}

int tka_store_fs_open(struct tka_store *s, const char *dir)
{
    if (fmt_copy(s->dir, sizeof s->dir, dir) >= sizeof s->dir || fs_mkdir_all(s->dir, 0755, NULL))
        return TKA_EIO;
    return tka_store_fs_index(s);
}

int tka_store_fs_index(struct tka_store *s)
{
    DIR *d = opendir(s->dir);
    if (!d)
        return TKA_EIO;
    int rc = 0;
    struct dirent *p;
    while (!rc && (p = readdir(d))) {
        char path[STORE_PATH_SIZE];
        if (p->d_name[0] == '.')
            continue;
        if (fmt(path, sizeof path, "%s/%s", s->dir, p->d_name) >= sizeof path)
            rc = TKA_EIO;
        else
            rc = scan_prefix(s, path);
    }
    closedir(d);
    return rc ? rc : finish_purge(s);
}

int tka_store_fs_get(const struct tka_store *s, const struct tka_hash *hash, struct tka_aum *a)
{
    char path[STORE_PATH_SIZE];
    struct info info;
    if (aum_path(s, path, hash))
        return TKA_EIO;
    return load_file(path, hash, a, &info);
}

static void put_time(struct cbor_w *w, uint64_t key, int64_t t)
{
    if (!t)
        return; /* omitempty */
    tka_cbor_put_head(w, CBOR_UINT, key);
    tka_cbor_put_head(w, t < 0 ? CBOR_NEGINT : CBOR_UINT, t < 0 ? (uint64_t)(-1 - t) : (uint64_t)t);
}

/* fsHashInfo to path, CTAP2-canonical as FS.commit. */
static int write_info(const char *path, const struct tka_aum *a, int64_t created, int64_t purged)
{
    struct cbor_w w = {file_buf, sizeof file_buf, 0, 0};
    tka_cbor_put_head(&w, CBOR_MAP, 1u + (created != 0) + (purged != 0));
    tka_cbor_put_head(&w, CBOR_UINT, FS_CBOR_AUM);
    tka_cbor_put_raw(&w, a->raw, a->len);
    put_time(&w, FS_CBOR_CREATED_UNIX, created);
    put_time(&w, FS_CBOR_PURGED_UNIX, purged);
    return w.overflow || atomic_file_write(path, file_buf, w.len, 0644) ? TKA_EIO : 0;
}

/* FS.commit: keeps an existing file's CreatedUnix (even unset), else records now. */
int tka_store_fs_commit(const struct tka_store *s, const struct tka_aum *a,
                        const struct tka_hash *hash, uint32_t *created)
{
    char path[STORE_PATH_SIZE];
    struct info info = {0};
    if (prefix_path(s, path, hash) || fs_mkdir_all(path, 0755, NULL) || aum_path(s, path, hash))
        return TKA_EIO;
    ssize_t n = read_file(path, FILE_MAX);
    if (n < 0 || parse_info(file_buf, (size_t)n, &info))
        info.created = (int64_t)time(NULL);
    int rc = write_info(path, a, info.created, 0);
    *created = commit_time(info.created, path);
    return rc;
}

int tka_store_fs_purge(const struct tka_store *s, const struct tka_hash *hash)
{
    char path[STORE_PATH_SIZE];
    struct info info;
    struct tka_aum aum;
    int rc = aum_path(s, path, hash) ? TKA_EIO : load_file(path, hash, &aum, &info);
    if (!rc) /* FS.PurgeAUMs: the same file, PurgedUnix set */
        rc = write_info(path, &aum, info.created, (int64_t)time(NULL));
    /* Gone or purged already: nothing to mark. */
    return rc == TKA_ENOENT ? 0 : rc;
}

int tka_store_fs_ancestor(const struct tka_store *s, struct tka_hash *out)
{
    char path[STORE_PATH_SIZE];
    if (ancestor_path(s, path))
        return TKA_EIO;
    errno = 0;
    ssize_t n = read_file(path, 32);
    int missing = n < 0 && errno == ENOENT;
    if (n != 32)
        return missing ? TKA_ENOENT : TKA_EINVAL;
    memcpy(out->b, file_buf, sizeof out->b);
    return 0;
}

int tka_store_fs_set_ancestor(const struct tka_store *s, const struct tka_hash *hash)
{
    char path[STORE_PATH_SIZE];
    if (ancestor_path(s, path))
        return TKA_EIO;
    return atomic_file_write(path, hash->b, sizeof hash->b, 0644) ? TKA_EIO : 0;
}

/* Removes path, a directory, with its files and subdirectories down to depth more levels;
 * path has room for cap bytes. */
static int remove_tree(char *path, size_t cap, unsigned depth)
{
    DIR *d = opendir(path);
    size_t len = strlen(path);
    int rc = 0;
    if (!d)
        return errno == ENOENT ? 0 : -1;
    for (struct dirent *e; (e = readdir(d));) {
        struct stat st;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        int ok = fmt(path + len, cap - len, "/%s", e->d_name) < cap - len && !lstat(path, &st);
        if (ok && S_ISDIR(st.st_mode) && depth)
            ok = !remove_tree(path, cap, depth - 1);
        else if (ok)
            ok = !unlink(path);
        rc |= ok ? 0 : -1;
        path[len] = 0;
    }
    closedir(d);
    return rmdir(path) && errno != ENOENT ? -1 : rc;
}

int tka_store_fs_remove_all(const struct tka_store *s)
{
    char path[sizeof s->dir + (size_t)2 * TKA_HASH_TEXT + 2];
    fmt_copy(path, sizeof path, s->dir);
    return remove_tree(path, sizeof path, 1) ? TKA_EIO : 0;
}

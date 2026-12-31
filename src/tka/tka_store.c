/* The AUM index and the in-memory backend for tka.FS and tka.Mem.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka_store.h"
#include "tka/tka.h"
#include "tka/tka_internal.h"
#include "tka/tka_store_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

int tka_store_find(const struct tka_store *s, const struct tka_hash *hash)
{
    for (unsigned i = 0; i < s->n; i++)
        if (tka_hash_equal(&s->e[i].hash, hash))
            return (int)i;
    return -1;
}

unsigned tka_store_chain_count(const struct tka_store *s, const struct tka_hash *head,
                               unsigned limit)
{
    unsigned n = 0;
    while (n < limit) {
        int i = tka_store_find(s, head);
        if (i < 0)
            break;
        n++;
        if (!s->e[i].has_parent)
            break;
        head = &s->e[i].parent;
    }
    return n;
}

int tka_store_room(const struct tka_store *s, unsigned n, size_t bytes)
{
    if (n > TKA_MAX_AUMS - s->n)
        return TKA_ELIMIT_AUMS;
    if (!s->on_disk && bytes > s->mem_cap - s->mem_used)
        return TKA_ELIMIT_MEMORY;
    return 0;
}

int tka_store_index_add(struct tka_store *s, const struct tka_aum *a, const struct tka_hash *hash,
                        uint32_t created)
{
    int rc = tka_store_room(s, 1, 0);
    if (rc)
        return rc;
    struct tka_entry *e = &s->e[s->n++];
    e->hash = *hash;
    e->has_parent = tka_aum_parent(a, &e->parent);
    e->kind = a->kind;
    e->created = created;
    return 0;
}

int tka_store_open(struct tka_store *s, const char *dir, uint8_t *mem, size_t cap)
{
    memset(s, 0, sizeof *s);
    if (dir) {
        s->on_disk = *dir != 0;
        return tka_store_fs_open(s, dir);
    }
    s->mem = mem;
    s->mem_cap = (uint32_t)cap;
    return 0;
}

int tka_store_get(struct tka_store *s, const struct tka_hash *hash, struct tka_aum *a)
{
    int i = tka_store_find(s, hash);
    if (i < 0)
        return TKA_ENOENT;
    if (s->on_disk)
        return tka_store_fs_get(s, hash, a);
    return tka_aum_load(a, s->mem + s->e[i].mem_off, s->e[i].mem_len);
}

int tka_store_commit(struct tka_store *s, struct tka_verified v)
{
    const struct tka_aum *a = v.a;
    struct tka_hash hash;
    uint32_t created = tka_store_time((int64_t)time(NULL));
    tka_aum_hash(a, &hash);
    int at = tka_store_find(s, &hash);
    /* Checked before writing, so a store never holds more than it can index. */
    int rc = at >= 0 ? 0 : tka_store_room(s, 1, a->len);
    if (!rc && s->on_disk)
        rc = tka_store_fs_commit(s, a, &hash, &created);
    if (rc)
        return rc;
    if (at >= 0) { /* as a new commit, Mem takes now and FS keeps CreatedUnix */
        s->e[at].created = created;
        return 0;
    }
    (void)tka_store_index_add(s, a, &hash, created); /* has room: checked above */
    if (!s->on_disk) {
        memcpy(s->mem + s->mem_used, a->raw, a->len);
        s->e[s->n - 1].mem_off = s->mem_used;
        s->e[s->n - 1].mem_len = a->len;
        s->mem_used += a->len;
    }
    return 0;
}

int tka_store_purge(struct tka_store *s, unsigned i)
{
    struct tka_entry *e = &s->e[i];
    if (s->on_disk) {
        int rc = tka_store_fs_purge(s, &e->hash);
        if (rc)
            return rc;
    } else {
        uint32_t end = e->mem_off + e->mem_len;
        memmove(s->mem + e->mem_off, s->mem + end, s->mem_used - end);
        for (unsigned k = 0; k < s->n; k++)
            s->e[k].mem_off -= s->e[k].mem_off >= end ? e->mem_len : 0;
        s->mem_used -= e->mem_len;
    }
    memmove(e, e + 1, (s->n - i - 1) * sizeof *e);
    s->n--;
    return 0;
}

int tka_store_ancestor(struct tka_store *s, struct tka_hash *out)
{
    if (s->on_disk)
        return tka_store_fs_ancestor(s, out);
    if (!s->has_ancestor)
        return TKA_ENOENT;
    *out = s->ancestor;
    return 0;
}

int tka_store_set_ancestor(struct tka_store *s, const struct tka_hash *hash)
{
    if (s->on_disk)
        return tka_store_fs_set_ancestor(s, hash);
    s->ancestor = *hash;
    s->has_ancestor = 1;
    return 0;
}

int tka_store_remove_all(struct tka_store *s)
{
    s->n = 0;
    s->mem_used = 0;
    s->has_ancestor = 0;
    if (!s->on_disk || !tka_store_fs_remove_all(s))
        return 0;
    (void)tka_store_fs_index(s); /* as tka.FS, which re-reads its index from what is left */
    return TKA_EIO;
}

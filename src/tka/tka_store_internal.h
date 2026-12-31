/* The directory backend and its shared index. */
#ifndef SUBSCALE_TKA_STORE_INTERNAL_H
#define SUBSCALE_TKA_STORE_INTERNAL_H
#include "tka/tka.h"
#include "tka/tka_store.h"
int tka_store_index_add(struct tka_store *s, const struct tka_aum *a, const struct tka_hash *hash,
                        uint32_t created);
int tka_store_fs_open(struct tka_store *s, const char *dir);
/* Indexes the AUM files under s->dir into s's empty index. */
int tka_store_fs_index(struct tka_store *s);
int tka_store_fs_get(const struct tka_store *s, const struct tka_hash *hash, struct tka_aum *a);
int tka_store_fs_commit(const struct tka_store *s, const struct tka_aum *a,
                        const struct tka_hash *hash, uint32_t *created);
int tka_store_fs_purge(const struct tka_store *s, const struct tka_hash *hash);
int tka_store_fs_ancestor(const struct tka_store *s, struct tka_hash *out);
int tka_store_fs_set_ancestor(const struct tka_store *s, const struct tka_hash *hash);
int tka_store_fs_remove_all(const struct tka_store *s);

static inline uint32_t tka_store_time(int64_t t)
{
    if (t <= 0)
        return 0;
    return t < UINT32_MAX ? (uint32_t)t : UINT32_MAX;
}
#endif

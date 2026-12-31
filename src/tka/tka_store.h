/* The AUM store: tka.FS in a directory, as the reference lays it out (one CBOR file per AUM
 * under a two-character prefix directory, plus last_active_ancestor), or memory. Callers
 * hold a store by value, so its type is here; its index of hashes and parents is tka's to
 * read (tools/checks/single_owner.py holds that outside src/tka), and AUM contents are read
 * on demand. Outside src/tka a store changes only through tka/tka_authority.h and
 * tka_store_remove_all. */
#ifndef SUBSCALE_TKA_STORE_H
#define SUBSCALE_TKA_STORE_H
#include "base/key.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>

struct tka_entry {
    struct tka_hash hash, parent;
    uint8_t has_parent, kind;
    uint16_t mem_len;
    uint32_t mem_off;
    uint32_t created; /* CommitTime in Unix seconds: CreatedUnix, else the file's mtime */
};
struct tka_store {
    char dir[384];
    uint8_t *mem;
    uint32_t mem_cap, mem_used;
    struct tka_hash ancestor; /* memory only */
    uint8_t has_ancestor;
    uint8_t on_disk;
    unsigned n;
    struct tka_entry e[TKA_MAX_AUMS];
};
/* The number of AUMs the store holds. */
static inline unsigned tka_store_count(const struct tka_store *s)
{
    return s->n;
}
/* Opens dir (creating it) and indexes it, or a memory store in mem when dir is NULL. */
int tka_store_open(struct tka_store *s, const char *dir, uint8_t *mem, size_t cap);
/* The stored AUM with this hash into a; TKA_ENOENT when absent. */
int tka_store_get(struct tka_store *s, const struct tka_hash *hash, struct tka_aum *a);
/* The index entry of hash, or -1. */
int tka_store_find(const struct tka_store *s, const struct tka_hash *hash);
/* Length of the indexed chain from head, up to limit. Compaction can leave its last
 * entry's parent absent from the index. */
unsigned tka_store_chain_count(const struct tka_store *s, const struct tka_hash *head,
                               unsigned limit);
/* The last active ancestor into out: 0, TKA_ENOENT when none is recorded, or TKA_EINVAL when
 * its record cannot be read. */
int tka_store_ancestor(struct tka_store *s, struct tka_hash *out);
/* RemoveAll for a directory store: its AUM files, prefix directories, last_active_ancestor
 * and the directory itself. A memory store is emptied. 0, or TKA_EIO with the index holding
 * the AUMs still on disk. */
int tka_store_remove_all(struct tka_store *s);
#endif

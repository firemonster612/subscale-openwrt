#define _GNU_SOURCE
/* Deduplicate serialized user profiles per IPN watch, with a fixed entry limit. */
#include "localapi/localapi_notify_profiles.h"
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

enum {
    PROFILE_CACHE_MAX = 2 * NETMAP_MAX_PEERS + 1
};
struct localapi_profile_entry {
    int64_t id;
    uint8_t digest[16];
};

void localapi_profiles_clear(struct localapi_notify_profiles *p)
{
    if (p->entries)
        munmap(p->entries, PROFILE_CACHE_MAX * sizeof *p->entries);
    p->entries = NULL;
    p->used = p->oldest = 0;
    p->have_self = 0;
}

void localapi_profiles_self(struct localapi_notify_profiles *p, int64_t id, int64_t user,
                            const char *stable_id)
{
    if (!p->have_self || p->self != id || p->user != user || strcmp(p->stable_id, stable_id) != 0) {
        p->used = p->oldest = 0;
        p->self = id;
        p->user = user;
        fmt_copy(p->stable_id, sizeof p->stable_id, stable_id);
        p->have_self = 1;
    }
}

static void hash_json(void *ctx, const char *s, size_t n)
{
    crypto_sha256_update(ctx, s, n);
}

int localapi_profiles_changed(struct localapi_notify_profiles *p, int64_t id,
                              void (*write)(struct json_w *, const void *), const void *ctx)
{
    if (!p->entries) {
        void *entries = mmap(NULL, PROFILE_CACHE_MAX * sizeof *p->entries, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (entries == MAP_FAILED)
            return 1;
        p->entries = entries;
    }
    size_t i = 0;
    while (i < p->used && p->entries[i].id != id)
        i++;
    crypto_sha256_ctx hash;
    crypto_sha256_init(&hash);
    struct json_window window = {.write = hash_json, .ctx = &hash};
    struct json_w w;
    json_w_window(&w, &window);
    write(&w, ctx);
    if (w.overflow)
        return 1;
    uint8_t digest[32];
    crypto_sha256_final(&hash, digest);
    if (i < p->used) {
        if (!memcmp(p->entries[i].digest, digest, sizeof p->entries[i].digest))
            return 0;
    } else if (p->used < PROFILE_CACHE_MAX)
        p->used++;
    else {
        i = p->oldest;
        p->oldest = (p->oldest + 1) % PROFILE_CACHE_MAX;
    }
    p->entries[i].id = id;
    memcpy(p->entries[i].digest, digest, sizeof p->entries[i].digest);
    return 1;
}

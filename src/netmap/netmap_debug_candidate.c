/* Convert a candidate MapResponse without publishing it to the live daemon. */
#define _GNU_SOURCE
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "netmap/netmap_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>

static struct {
    struct netmap map;
    void *arena;
} netmap_candidate;
static const size_t candidate_arena_size = (size_t)NETMAP_STORE_BYTES;

void netmap_debug_candidate_release(void)
{
    if (netmap_candidate.arena) {
        munmap(netmap_candidate.arena, candidate_arena_size);
        netmap_candidate.arena = NULL;
    }
}
const struct netmap *netmap_debug_candidate(const char *raw, size_t n, const char **error)
{
    netmap_debug_candidate_release();
    void *arena = mmap(NULL, candidate_arena_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) {
        *error = "candidate exceeds netmap storage";
        return NULL;
    }
    netmap_candidate.arena = arena;
    struct netmap *m = &netmap_candidate.map;
    netmap_init(m, arena, candidate_arena_size);
    netmap_reset(m);
    int rc = netmap_feed(m, (const uint8_t *)raw, n);
    if (!rc)
        rc = netmap_end_candidate(m);
    else
        netmap_abort(m);
    if (rc == 1)
        return m;
    netmap_debug_candidate_release();
    *error = "invalid candidate MapResponse";
    return NULL;
}

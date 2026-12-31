/* The netmap JSON the debug LocalAPI writes (netmap_debug_*.c), left out with the debug
 * feature. */
#ifndef SUBSCALE_NETMAP_DEBUG_H
#define SUBSCALE_NETMAP_DEBUG_H
#include "netmap/netmap.h"
#include "proto/json_write.h"

void netmap_debug_filter_matches(struct json_w *w, const struct netmap *m);
/* Where a filter reply written in steps stands: the next rule of the map it began on. */
struct netmap_debug_filter_cursor {
    struct nm_filter_group_ref group;
    struct nm_filter_rule_ref rule;
    uint32_t commit; /* the map's commit stamp at the first step */
    uint8_t started, matches;
};
/* Writes the array's next element, the next rule or its matches, and returns nonzero while
 * more follow. A map whose records moved since the first step (struct netmap's commit)
 * overflows w. */
int netmap_debug_filter_step(struct json_w *w, const struct netmap *m,
                             struct netmap_debug_filter_cursor *c);
void netmap_debug_knobs(struct json_w *w, const struct netmap *m);
/* Decode a standalone MapResponse for inspection. The result stays valid until release.
 * On failure returns NULL and sets *error. Only one candidate is held at once. */
const struct netmap *netmap_debug_candidate(const char *raw, size_t n, const char **error);
void netmap_debug_candidate_release(void);
#endif

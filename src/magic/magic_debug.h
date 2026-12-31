/* The magic module's debug feature (magic_debug*.c): the operations the debug LocalAPI
 * calls, and the hooks the core calls, which are no-ops when the feature is omitted. */
#ifndef SUBSCALE_MAGIC_DEBUG_H
#define SUBSCALE_MAGIC_DEBUG_H
#include "base/key.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

/* Peer path changes the history records. */
enum magic_debug_event {
    MAGIC_DEBUG_DERP,
    MAGIC_DEBUG_DISCO,
    MAGIC_DEBUG_ENDPOINTS,
    MAGIC_DEBUG_DELETE,
    MAGIC_DEBUG_PONG_UPDATE,
    MAGIC_DEBUG_PONG_LATENCY,
    MAGIC_DEBUG_CMM,
    MAGIC_DEBUG_RESET,
    MAGIC_DEBUG_DELETE_SEND,
    MAGIC_DEBUG_DELETE_CANDIDATE,
    MAGIC_DEBUG_DELETE_CMM
};
#ifndef UTS_OMIT_DEBUG
struct html_buf;
void magic_debug_page(struct html_buf *w);
/* Debug operations return NULL or the pinned diagnostic. */
const char *magic_debug_action(const char *action, int64_t value);
void magic_debug_set_logging(int enabled);
int magic_debug_logging(void);
const char *magic_debug_peer_changes(struct json_w *w, const struct node_public *peer);
void magic_debug_relay_servers(struct json_w *w);
/* The home region, or the one force-prefer-derp and derp-set-on-demand chose. */
uint16_t magic_debug_home(uint16_t region);
int magic_debug_homeless(void);
void magic_debug_history_update(void);
/* The history update for one peer of the netmap magicsock has, whose endpoints or home DERP
 * alone changed. */
void magic_debug_history_peer(const struct nm_node *n);
void magic_debug_history_reset(void);
void magic_debug_history_clear(void);
void magic_debug_history_event(const struct node_public *node, unsigned kind,
                               const struct netaddr *addresses, size_t count);
#else
static inline void magic_debug_set_logging(int enabled)
{
    (void)enabled;
}
static inline int magic_debug_logging(void)
{
    return 0;
}
static inline uint16_t magic_debug_home(uint16_t region)
{
    return region;
}
static inline int magic_debug_homeless(void)
{
    return 0;
}
static inline void magic_debug_history_update(void)
{
}
static inline void magic_debug_history_peer(const struct nm_node *n)
{
    (void)n;
}
static inline void magic_debug_history_reset(void)
{
}
static inline void magic_debug_history_clear(void)
{
}
static inline void magic_debug_history_event(const struct node_public *node, unsigned kind,
                                             const struct netaddr *addresses, size_t count)
{
    (void)node;
    (void)kind;
    (void)addresses;
    (void)count;
}
#endif
#endif

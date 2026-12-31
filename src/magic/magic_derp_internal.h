/* magicsock's DERP side: the regions' connections (magic_derp.c), sends over them
 * (magic_derp_send.c), oversized frames
 * streamed through them (magic_derp_stream.c), the node a region dials (magic_derp_node.c)
 * and the netmap's DERP map (magic_derp_map.c). */
#ifndef SUBSCALE_MAGIC_DERP_INTERNAL_H
#define SUBSCALE_MAGIC_DERP_INTERNAL_H
#include "base/key.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>

struct netlink_change;
/* magic_derp.c: at most DERPCONN_MAX regions. send dials on demand. A NULL peer, from
 * a peer-supplied DERP address with no node key, sends nothing and returns -1. init
 * keeps magic_init's callbacks, for derps. */
void magic_derp_init(const struct magic_cb *cb);
int magic_derp_send(uint16_t region, const struct node_public *peer, const uint8_t *p, size_t n);
/* Generated large disco packet, producer lifetime follows derpconn_send_large. */
int magic_derp_send_large(uint16_t region, const struct node_public *peer, size_t n,
                          void (*produce)(void *, uint8_t *, size_t, size_t), void *ctx);
void magic_derp_set_home(uint16_t region);
/* When the region's connection last received a frame (ms, every 5 s at most), 0 never. */
enum magic_derp_clock {
    MAGIC_DERP_HEARD,
    MAGIC_DERP_WRITE
};
uint64_t magic_derp_activity(uint16_t region, enum magic_derp_clock clock);
/* setDERPMap: close the regions whose definition changed or left the map; a redefined
 * home is home no more. */
void magic_derp_map_changed(void);
/* Close every region's connection, keeping the home region to dial again. */
void magic_derp_close_all(void);
void magic_derp_forget_home(void);
void magic_derp_rebind(const struct netlink_change *change);
int magic_derp_connected(uint16_t region);

#ifndef UTS_OMIT_HEALTH
void magic_derp_health_refresh(void);
void magic_derp_health_problem(uint16_t region, const uint8_t *problem, size_t len);
#else
static inline void magic_derp_health_refresh(void)
{
}
static inline void magic_derp_health_problem(uint16_t region, const uint8_t *problem, size_t len)
{
    (void)region;
    (void)problem;
    (void)len;
}
#endif
/* magic_derp_stream.c: an oversized RecvPacket arriving over a region's DERP connection. */
struct magic_derp_stream {
    struct disco_stream disco;
    struct magic_src from;  /* src at the region's DERP address */
    struct node_public src; /* the sender, the frame's first bytes */
#ifndef UTS_OMIT_CAPTURE
    int capture_fd; /* fd plus one, or zero when not capturing */
#endif
};
#ifndef UTS_OMIT_CAPTURE
void magic_derp_capture_feed(struct magic_derp_stream *s, const uint8_t *p, size_t n, size_t offset,
                             size_t total);
void magic_derp_capture_drop(struct magic_derp_stream *s);
#else
static inline void magic_derp_capture_feed(struct magic_derp_stream *s, const uint8_t *p, size_t n,
                                           size_t offset, size_t total)
{
    (void)s;
    (void)p;
    (void)n;
    (void)offset;
    (void)total;
}
static inline void magic_derp_capture_drop(struct magic_derp_stream *s)
{
    (void)s;
}
#endif
/* Feed the frame's n bytes at offset of total: the sender's key, then a padded disco Ping
 * opened as it streams. Anything else that large fails the stream and is dropped. */
void magic_derp_stream_feed(struct magic_derp_stream *s, uint16_t region, const uint8_t *p,
                            size_t n, size_t offset, size_t total);
/* Drop a stream its connection cut short. */
void magic_derp_stream_drop(struct magic_derp_stream *s);
/* magic_derp_node.c: the region's index-th node that is not STUN-only, in node, with its
 * strings copied into text[cap]; -1 when there is none or its strings do not fit. */
struct derp_node;
int magic_derp_node(uint16_t region, unsigned index, struct derp_node *node, char *text,
                    size_t cap);

/* magic_derp_map.c. The netmap's DERP map, or NULL. A region's definition hash (zero
 * when the map lacks the region), and the whole map's with its HomeParams, are what
 * setDERPMap compares. */
struct nm_derp;
enum {
    MAGIC_DERP_HASH_SIZE = 16 /* BLAKE2s-128 */
};
const struct nm_derp *magic_derp_map(void);
void magic_derp_region_def(uint16_t id, uint8_t out[MAGIC_DERP_HASH_SIZE]);
void magic_derp_map_hash(uint8_t out[MAGIC_DERP_HASH_SIZE]);

#endif

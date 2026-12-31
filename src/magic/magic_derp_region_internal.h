/* A DERP region's slot, shared by its connection's lifecycle (magic_derp.c) and the send
 * path (magic_derp_send.c), and by no other file. */
#ifndef SUBSCALE_MAGIC_DERP_REGION_INTERNAL_H
#define SUBSCALE_MAGIC_DERP_REGION_INTERNAL_H
#include "base/key.h"
#include "base/loop.h"
#include "derp/derpconn.h"
#include "magic/magic_derp_internal.h"
#include "wg/wg.h"
#include <stdbool.h>
#include <stdint.h>

enum {
    /* Go buffers 32 writes per region while it dials (bufferedDerpWritesBeforeDrop).
     * We keep the latest WireGuard handshake message, the largest being a 148-byte
     * initiation: losing it costs a 5 s rekey timeout, as when a session resumed
     * after a profile switch answers its peer before DERP reconnects. */
    REGION_PENDING_MAX = WG_INITIATION_SIZE,
    /* The dialed node's strings, NUL-terminated: magic_derp_node refuses a node whose
     * strings do not fit. */
    REGION_NODE_TEXT_SIZE = 576
};

/* A region slot's state; region_enter in magic_derp.c is the only writer, and
 * region_successors there is its diagram. A link change pings again a region already
 * PINGING. retry redials a DIALING region and reconnects a PINGING one whose pong is late. */
enum region_state {
    REGION_FREE,      /* unused: id means nothing */
    REGION_DIALING,   /* its connection starting, or waiting to retry */
    REGION_CONNECTED, /* derpconn reported connected */
    REGION_PINGING    /* connected, and a ping checks it still works after a link change */
};
struct region {
    struct magic_derp_stream large; /* an oversized RecvPacket streaming through */
    uint64_t last_write, heard;     /* heard: last frame received, ms */
    struct loop_timer retry;
    struct derp_node node;
    unsigned failures, node_index;
    uint16_t id;
    uint8_t state;       /* enum region_state */
    uint8_t pending_len; /* the handshake message waiting in pending, 0 for none */
    uint8_t ping[DERPCONN_PING_SIZE];
    uint8_t def[MAGIC_DERP_HASH_SIZE]; /* the region's definition when dialed */
    struct node_public pending_peer;
    uint8_t pending[REGION_PENDING_MAX];
    char text[REGION_NODE_TEXT_SIZE]; /* the node's strings, borrowed by the connection */
};

/* magic_derp.c */
/* The open region for id (dialing or connected), NULL for none or id 0. */
struct region *magic_derp_find(uint16_t id);
/* The open region for id, else a slot dialing it, replacing the least recently written
 * non-home region when all are taken. NULL without a key, network or slot. */
struct region *magic_derp_connect_region(uint16_t id);
struct derpconn *magic_derp_conn(struct region *r);
/* Connected, with or without a ping out. */
static inline bool magic_derp_region_live(const struct region *r)
{
    return r->state == REGION_CONNECTED || r->state == REGION_PINGING;
}

/* magic_derp_send.c: send, and forget, the handshake message r queued while it dialed. */
void magic_derp_send_pending(struct region *r);
#endif

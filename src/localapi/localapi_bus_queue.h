/* The IPN bus's per-watcher queues: each watcher has up to LOCALAPI_BUS_QUEUE_LEN
 * notifications pending, as ipnlocal's per-session channel, plus the one it is sending.
 * Their serialized bodies live in one bounded store, and watchers whose bodies have the same
 * bytes share one copy. A watcher falls behind when its queue is full, when it would hold
 * more of the store than it may, or when the store needs room and it holds the store's oldest
 * body; nothing else makes it lose a notification. */
#ifndef SUBSCALE_LOCALAPI_BUS_QUEUE_H
#define SUBSCALE_LOCALAPI_BUS_QUEUE_H
#include "netmap/netmap_peers.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>

struct json_w;

/* The largest notification planned for: an initial one with the prefs and every peer's
 * status, which takes about 950 bytes a peer. */
#define LOCALAPI_BUS_BODY_BYTES (NETMAP_MAX_PEERS * 1024u + IPN_PREFS_JSON)
enum {
    LOCALAPI_BUS_QUEUE_LEN = 128, /* ipnlocal's channel: make(chan *ipn.Notify, 128) */
    /* What a watcher without write permission may hold: the largest notification and the
     * small ones that arrive while it sends that. */
    LOCALAPI_BUS_READER_BYTES = LOCALAPI_BUS_BODY_BYTES + (64u << 10),
    /* The bodies of every watcher's pending notifications: two of the largest, rounded up to
     * a power of two (4 MiB at 1,024 peers, 256 KiB at eco's 64). */
    LOCALAPI_BUS_STORE_BYTES = 1u << (32 - __builtin_clz(2 * LOCALAPI_BUS_BODY_BYTES - 1)),
};

/* Why a watcher stopped receiving. BEHIND keeps the rest of the line it was sending;
 * TORN lost it, because the store needed the bytes. */
enum localapi_bus_lag {
    LOCALAPI_BUS_CURRENT,
    LOCALAPI_BUS_BEHIND,
    LOCALAPI_BUS_TORN
};

/* A free watcher slot, below LOCALAPI_CONNS_MAX, or -1. With hold_max below
 * LOCALAPI_BUS_STORE_BYTES, the watcher falls behind rather than hold more than hold_max bytes
 * of the store, apart from the notification being sent. */
int localapi_bus_queue_open(uint32_t hold_max);
void localapi_bus_queue_close(int watcher);
/* Writes one notification as watcher receives it, without json.Encoder's newline. */
typedef void localapi_bus_writer(struct json_w *w, int watcher, const void *ctx);
/* Queues one notification for each watcher in the targets bitmask that is current. A
 * watcher that cannot take it, or loses its pending bodies to make room, falls behind.
 * write must not send a notification itself. */
void localapi_bus_queue_send(unsigned targets, localapi_bus_writer *write, const void *ctx);
/* Copies up to cap bytes of watcher's next pending notification into out; 0 when none. */
size_t localapi_bus_queue_read(int watcher, char *out, size_t cap);
enum localapi_bus_lag localapi_bus_queue_lag(int watcher);
/* Drops what watcher has pending, except the rest of a line it is sending, and makes it
 * current again. */
void localapi_bus_queue_restart(int watcher);
#endif

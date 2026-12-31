/* The peer relay client's bounds and the calls between its two parts: magic_relay.c
 * (servers, allocation, timers) and magic_relay_bind.c (bind handshakes and probing), each
 * owning its own tables. Every table is fixed; each bound below says what happens when it
 * is full. */
#ifndef SUBSCALE_MAGIC_RELAY_H
#define SUBSCALE_MAGIC_RELAY_H
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>

struct path;

enum {
    /* Candidate servers from one netmap; later candidates are left out. */
    RELAY_SERVERS = 16,
    /* Allocation requests in flight; a peer's discovery skips servers past it. */
    RELAY_ALLOCS = 16,
    /* Bind handshakes in flight, each counted for the peer it is for, whether our
     * allocation or that peer's CallMeMaybeVia started it. At the bound a new handshake
     * ends the oldest of the peer holding the most, or of its own peer when none holds
     * more. A peer loses a handshake to another only while it holds more than that peer
     * and no fewer than any, so a peer holding fewer than the largest holder is never
     * refused, and one peer's messages end a handshake for another peer, ours included,
     * only when that peer holds the most. */
    RELAY_HANDSHAKES = 8,
    /* limitPings: disco pings one handshake may send. */
    RELAY_PINGS = 10,
    /* relaymanager.go and magicsock.go timings. */
    RELAY_ALLOC_RETRY_MS = 3000,     /* udprelay.ServerRetryAfter */
    RELAY_ALLOC_TIMEOUT_MS = 10000,  /* allocateUDPRelayEndpointRequestTimeout */
    RELAY_HANDSHAKE_MAX_MS = 30000,  /* maxHandshakeLifetime */
    RELAY_DISCOVER_EVERY_MS = 30000, /* discoverUDPRelayPathsInterval */
    RELAY_UPGRADE_EVERY_MS = 60000,  /* upgradeUDPRelayInterval */
};

/* magic_relay_bind.c. handleNewServerEndpointRunLoop for the server endpoint in msg (an
 * allocation response or a CallMeMaybeVia), which it consumes: the endpoints are filtered
 * in place and the message becomes the Bind it sends. allocated says we asked for it, so
 * the peer hears of it in a CallMeMaybeVia. */
void magic_relay_endpoint(struct path *p, struct disco_msg *msg, int allocated, uint64_t now);
/* A Ping or Pong through a relay, from the peer of path p. */
void magic_relay_probe(struct path *p, const struct magic_src *src, const struct disco_msg *m);
/* How many handshakes are for p. */
size_t magic_relay_handshakes(const struct path *p);
/* Ends every handshake for p. */
void magic_relay_handshakes_stop(const struct path *p);
/* Ends handshakes that passed their deadline; returns the next deadline. */
uint64_t magic_relay_handshakes_tick(uint64_t now);
#endif

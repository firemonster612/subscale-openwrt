/* Test-only entry points into the engine's WireGuard device, for what only a peer with a
 * live WireGuard session would otherwise produce. Product code never calls these. */
#ifndef SUBSCALE_ENGINE_TESTING_H
#define SUBSCALE_ENGINE_TESTING_H

#include "base/key.h"
#include "wg/wg.h"
#include <stddef.h>
#include <stdint.h>

/* Hand the engine the n-byte IP packet at ip as WireGuard does once it has decrypted it
 * from peer, a configured peer. */
void engine_test_deliver(const struct node_public *peer, uint8_t *ip, size_t n);
/* The message WireGuard asks for first in a new session with peer, built in ip: its length,
 * or 0 for none or when it does not fit cap. */
size_t engine_test_priority(const struct node_public *peer, uint8_t *ip, size_t cap);
/* Whether WireGuard has peer configured. */
int engine_test_has_peer(const struct node_public *peer);
/* The newest packet staged for peer, waiting for its first handshake, or NULL; *count gets
 * how many wait. */
const struct wg_staged *engine_test_staged(const struct node_public *peer, unsigned *count);
#endif

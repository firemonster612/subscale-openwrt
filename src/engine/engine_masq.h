/* Masquerade NAT between our native addresses and those peers know us by. */
#ifndef SUBSCALE_ENGINE_MASQ_H
#define SUBSCALE_ENGINE_MASQ_H
#include "netmap/netmap.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>

/* engine_masq.c: masquerade NAT. reset takes self's native addresses, then
 * add_peer records each peer's masquerade addresses for its slot. */
void engine_masq_reset(const struct netmap *nm, const struct nm_node *self);
void engine_masq_add_peer(const struct netmap *nm, const struct nm_node *n, size_t slot);
/* Rewrite a packet from our native address to the masquerade address its
 * destination's peer knows us by (after the outbound filter), and an inbound
 * packet to a masquerade address back to the native one (before the inbound
 * filter). ip is q's writable buffer; q's addresses are updated. */
void engine_masq_snat(uint8_t *ip, struct packet *q);
/* Returns the original destination from the masquerade table, or NULL when unchanged. */
const uint8_t *engine_masq_dnat(uint8_t *ip, struct packet *q);
#endif

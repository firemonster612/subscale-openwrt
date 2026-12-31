/* TSMP, which engine_tsmp.c parses and builds, and the ping replies engine_ping.c matches. */
#ifndef SUBSCALE_ENGINE_TSMP_H
#define SUBSCALE_ENGINE_TSMP_H
#include "base/key.h"
#include "base/netaddr.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>

/* The bytes a ping matches its reply by: a TSMP ping's data, which its pong echoes, and an
 * ICMP echo's identifier, sequence number and payload. */
enum {
    ENGINE_PING_TOKEN = 8
};
enum {
    ENGINE_TSMP_REJECT_LEN = 7,
    ENGINE_TSMP_REJECT_ACL = 'A',
    ENGINE_TSMP_REJECT_SHIELDS = 'S',
    ENGINE_TSMP_REJECT_TRANSIT = 'T',
};
/* engine_ping.c: a TSMP pong with data from peer's address from, and the PeerAPI port it
 * names (0 for none), ends the ping waiting for it. */
void engine_ping_pong(const struct node_public *peer, const struct netaddr *from,
                      const uint8_t data[ENGINE_PING_TOKEN], uint16_t peerapi_port);
/* Consume q from peer when it is the ICMP echo reply a ping waits for: returns 1. */
int engine_ping_echo_reply(const struct node_public *peer, const struct packet *q);
/* engine_tsmp.c: consume any TSMP packet from peer, returning 1, or 0 for another protocol:
 * a disco key advertisement goes to magicsock, a ping is answered with a pong naming q's
 * destination's PeerAPI port, and a pong goes to engine_ping_pong. */
int engine_tsmp_receive(const struct node_public *peer, const struct packet *q);
/* Build in engine_ip_buffer() the TSMP ping carrying data. Returns the packet's length. */
size_t engine_tsmp_ping(int family, const uint8_t *src, const uint8_t *dst,
                        const uint8_t data[ENGINE_PING_TOKEN]);
/* Build in engine_ip_buffer() the TSMP TailscaleRejectedHeader (net/packet/tsmp.go:25-188)
 * that answers q, a dropped IPv4 flow: '!', its protocol, the reason ('S' for shields-up,
 * else 'A' for the rules) and both ports. Returns the packet's length. */
size_t engine_tsmp_reject(const struct packet *q, int shields);
size_t engine_tsmp_reject_transit(const struct packet *q);
/* Build in engine_ip_buffer() the TSMPDiscoKeyAdvertisement (net/packet/tsmp.go:276-316):
 * 'a' and the disco key. Returns the packet's length. */
size_t engine_tsmp_disco_key(int family, const uint8_t *src, const uint8_t *dst,
                             const struct disco_public *disco);
/* PriorityMessageForPeer: our disco key advertised to peer, from our first single address of
 * the family of the peer's first address, in ip; 0 when the peer is not in the running
 * netmap, is WireGuard-only, or no address fits, or cap is too small. */
size_t engine_tsmp_priority(const struct node_public *peer, uint8_t *ip, size_t cap);
#endif

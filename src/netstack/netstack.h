/* Own the bounded lwIP interfaces, packet I/O and event-loop timer. */
#ifndef SUBSCALE_NETSTACK_H
#define SUBSCALE_NETSTACK_H
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>
struct netmap;

/* Output borrows the caller's TAILCFG_MTU-byte buffer until its callback returns. */
void netstack_init(uint8_t *buffer, void (*output)(size_t));
/* Select tailnet dialing and inbound routing; NULL keeps kernel networking. */
void netstack_userspace(int (*is_peer)(const struct netaddr *));
int netstack_local_ip(const struct netaddr *addr);
enum {
    NETSTACK_FORWARD_ADDRESSES = 16
};
enum netstack_vip_flags {
    NETSTACK_VIP_PRESENT = 1,
    NETSTACK_VIP_ACTIVE = 2
};
struct netstack_vip_entry {
    struct netaddr addr;
    unsigned flags;
};
#ifndef UTS_OMIT_SERVE
/* Replace the VIPs. Returns 1 when the address set changes. */
int netstack_vip_replace(const struct netstack_vip_entry *entries, size_t count);
unsigned netstack_vip_flags(const struct netaddr *addr);
#else
static inline int netstack_vip_replace(const struct netstack_vip_entry *entries, size_t count)
{
    (void)entries;
    (void)count;
    return 0;
}
static inline unsigned netstack_vip_flags(const struct netaddr *addr)
{
    (void)addr;
    return 0;
}
#endif
struct netstack_address;
/* Refcount one address-only netif for a forwarded destination; NULL on exhaustion. */
struct netstack_address *netstack_address_acquire(const struct netaddr *addr);
void netstack_address_release(struct netstack_address *address);
/* Feed a refused SYN with no listener, letting lwIP generate the protocol reset. */
void netstack_reject(const uint8_t *ip, size_t n);
/* Cancel an unaccepted handshake for this exact flow. */
void netstack_cancel_accept(const struct netaddr *src, const struct netaddr *dst);
#ifndef UTS_OMIT_NETSTACK
/* Whether userspace networking routes dst to a tailnet peer. */
int netstack_is_peer(const struct netaddr *dst);
int netstack_wants(const struct packet *packet);
#else
static inline int netstack_is_peer(const struct netaddr *dst)
{
    (void)dst;
    return 0;
}
static inline int netstack_wants(const struct packet *packet)
{
    (void)packet;
    return 0;
}
#endif
/* Whether an existing TCP listener or stream owns this local endpoint. */
int netstack_tcp_in_use(const struct netaddr *dst);
/* Replace local addresses from self, or clear them for NULL. Fails closed on capacity. */
int netstack_reconfig(const struct netmap *map);
/* Copies one authenticated, filtered IP packet that packet_parse accepted; oversized
 * packets are dropped. */
void netstack_input_packet(const struct packet *q);
/* netstack_input_packet for bytes not parsed yet; undecodable ones are dropped. */
void netstack_input(const uint8_t *ip, size_t n);
void netstack_close(void);
#endif

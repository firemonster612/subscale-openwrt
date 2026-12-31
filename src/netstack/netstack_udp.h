/* Exchange datagrams with an exact peer flow through lwIP. */
#ifndef SUBSCALE_NETSTACK_UDP_H
#define SUBSCALE_NETSTACK_UDP_H
#include "base/netaddr.h"
#include <stddef.h>

struct netstack_udp {
    void *pcb;
    void (*receive)(struct netstack_udp *, const void *, size_t);
};
/* Bind local and connect remote. Returns 0, or -1 on stack resource exhaustion. */
int netstack_udp_open(struct netstack_udp *u, const struct netaddr *remote,
                      const struct netaddr *local);
/* Choose a local self address and an ephemeral port for an outbound datagram flow. */
int netstack_udp_dial(struct netstack_udp *u, const struct netaddr *dst);
/* Whether an existing connected PCB owns this exact inbound tuple. */
int netstack_udp_in_use(const struct netaddr *src, const struct netaddr *dst);
/* Send one response, dropping it when the stack heap is exhausted. */
void netstack_udp_send(struct netstack_udp *u, const void *data, size_t n);
void netstack_udp_close(struct netstack_udp *u);
#endif

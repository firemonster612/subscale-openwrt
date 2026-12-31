/* Share address conversion and timer ownership within the lwIP glue. */
#ifndef SUBSCALE_NETSTACK_INTERNAL_H
#define SUBSCALE_NETSTACK_INTERNAL_H
#include "base/netaddr.h"
#include "lwip/err.h"
#include "lwip/ip_addr.h"
#include <stddef.h>
#include <sys/types.h>
struct conn_listener;
struct netstack_conn;
struct packet;
struct tcp_pcb;
struct tcp_pcb_listen;
void netstack_ip(ip_addr_t *ip, const struct netaddr *addr);
/* The inverse of netstack_ip: ip's family and bytes, with port. */
struct netaddr netstack_netaddr(const ip_addr_t *ip, uint16_t port);
int netstack_source(int family, ip_addr_t *ip);
void netstack_arm_timer(void);
int netstack_fail(err_t error);
err_t netstack_conn_accept(struct tcp_pcb *pcb,
                           struct netstack_conn *(*accept)(struct conn_listener *,
                                                           const struct netaddr *),
                           struct conn_listener *owner);
void netstack_conn_init(void);
void netstack_conn_notify(struct netstack_conn *c, unsigned events);
int netstack_udp_conn_open(struct netstack_conn *c, const struct netaddr *dst);
ssize_t netstack_udp_conn_read(struct netstack_conn *c, void *buf, size_t cap);
ssize_t netstack_udp_conn_write(struct netstack_conn *c, const void *buf, size_t n);
void netstack_udp_conn_rebind(struct netstack_conn *c);
/* The exact-address listener for dst, or NULL. */
struct tcp_pcb_listen *netstack_tcp_listener(const struct netaddr *dst);
/* The PCB in list that owns this inbound TCP packet's exact four-tuple. */
struct tcp_pcb *netstack_tcp_find(struct tcp_pcb *list, const struct packet *q);
/* Apply gVisor's TIME_WAIT rule to a SYN; nonzero when the packet must be dropped. */
int netstack_time_wait(const struct packet *q);
/* Whether q is a SYN for a paused listener, dropped so the peer resends it. */
int netstack_paused(const struct packet *q);
/* Whether lwIP's heap has room for this inbound packet, after reclaiming what peers resend. */
int netstack_budget_input(const struct packet *q, size_t n);
/* Whether a new TCP or UDP PCB fits outside the reserves. */
int netstack_budget_pcb(void);
/* How many of n bytes this connection may queue for sending now. */
size_t netstack_budget_send(const struct tcp_pcb *pcb, size_t n);
#endif

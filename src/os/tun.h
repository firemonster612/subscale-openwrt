/* The daemon's one Linux packet TUN. It opens with a virtio-net header and TCP and UDP
 * segmentation offload, as wireguard-go does: one read may carry a large segment that
 * tun_read cuts into packets, and tun_queue gathers an event-loop pass's packets into few
 * coalesced writes. */
#ifndef SUBSCALE_TUN_H
#define SUBSCALE_TUN_H
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <sys/types.h>
#define TUN_MTU TAILCFG_MTU
/* The TUN tailscaled's --tun flag names by default. */
#define TUN_DEFAULT_NAME "tailscale0"
/* Whether name can name the TUN: an interface name, not a path or a "%d" pattern. */
int tun_name_valid(const char *name);
struct netmap;
struct nm_node;
/* Open the TUN; NULL selects TUN_DEFAULT_NAME. Returns its nonblocking CLOEXEC fd for the caller's
 * event-loop handle, or -1 with errno. Remove that handle, then tun_close the device. */
int tun_open(const char *name);
/* One IP packet per call, without packet information headers: the next packet of the
 * last frame read, else the first of a new one. A discarded virtio frame returns 0
 * and consumes one read. The buffer must hold the current MTU; smaller buffers fail
 * without consuming data. EAGAIN means retry on the next readiness notification. */
ssize_t tun_read(void *packet, size_t capacity);
/* Whether the last frame read still holds packets, which must be read before the
 * caller waits on the fd again. */
int tun_read_pending(void);
/* Flush queued packets, then write one packet. Returns its size, or -1 with errno. */
ssize_t tun_write(const void *packet, size_t size);
/* Queue a copy of one packet for the writes at the end of the event-loop pass, where
 * failures count as METRIC_DROP_IN_ERROR. Returns 0, or -1 with errno. */
int tun_queue(const void *packet, size_t size);
/* Write what tun_queue holds now, within loop_wait_writable's limit per flush.
 * Returns 0, or -1 with the errno of a failed write. */
int tun_flush(void);
/* Stop coalescing GRO_TCP_OFF and/or GRO_UDP_OFF (proto/gro.h) for the device's life. */
void tun_gro_disable(unsigned off);
/* Drop queued packets and close the device. */
void tun_close(void);
#ifndef UTS_OMIT_GRO
/* SetLinkFeaturesPostUp, once the link is up: the TS_TUN_DISABLE_*_GRO knobs and the
 * probe that turns coalescing off where the kernel rejects it. */
void tun_gro_link_up(void);
/* The disable-tun-udp-gro and disable-tun-tcp-gro node attributes. */
void tun_gro_knobs(const struct netmap *nm, const struct nm_node *self);
#else
static inline void tun_gro_link_up(void)
{
}
static inline void tun_gro_knobs(const struct netmap *nm, const struct nm_node *self)
{
    (void)nm;
    (void)self;
}
#endif
#endif

/* magicsock's view of the network: netcheck rounds and their history, the port mapper, the
 * preferred DERP region, the UDP sockets and their batched I/O, and the reports of NetInfo
 * and endpoints upward (magic_report.c). */
#ifndef SUBSCALE_MAGIC_NET_INTERNAL_H
#define SUBSCALE_MAGIC_NET_INTERNAL_H
#include "base/netaddr.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct loop_fd;
struct netlink_change;
struct netmap;
struct nm_node;
struct nm_derp_node;
struct nm_region;
struct path;
/* Whether the last netcheck report carries NetInfo (magic_report.c). */
int magic_report_has_netinfo(void);

/* magic_netcheck.c. restun asks for a fresh STUN round and endpoint update. */
void magic_netcheck_config(void);
void magic_restun(const char *why);
struct stun_packet;
void magic_stun_input(const struct stun_packet *stun, const struct netaddr *from);
void magic_netcheck_stop(void);
void magic_netcheck_link_change(const struct netlink_change *change);
/* The standalone netcheck: one round, its result to done instead of magicsock. */
void magic_netcheck_standalone(enum magic_check_round round,
                               void (*done)(const struct netcheck_result *), magic_check_log *log);
/* magic_portmap.c: the port mapper's lifecycle. ensure starts it mapping port (0 for
 * any), unless already running, and says whether this round can probe it. stop follows
 * an identity change, close drains its last requests at shutdown, and external is the
 * mapped address, family 0 for none. */
enum magic_portmap_state {
    MAGIC_PORTMAP_FAILED,
    MAGIC_PORTMAP_STOPPING,
    MAGIC_PORTMAP_READY
};
int magic_portmap_disabled(void);
enum magic_portmap_state magic_portmap_ensure(uint16_t port);
struct netaddr magic_portmap_external(void);
void magic_portmap_stop(void);
void magic_portmap_close(void);
void magic_portmap_link_change(const struct netlink_change *change);
/* magic_home.c: the round's preferred region by scored latency, unless the previous one,
 * *preferred, is not clearly slower and answered STUN or received a DERP frame since
 * started or within PreferredDERPFrameTime; with no latency at all it stays while heard
 * within PreferredDERPKeepAliveTimeout. 0 for none; *preferred becomes the result. */
uint16_t magic_preferred_region(const struct netcheck_result *r, uint16_t *preferred,
                                uint64_t started);
uint16_t magic_check_preferred(const struct netcheck_result *r, uint16_t previous);

/* magic_socket.c: the UDP sockets, by family slot. fd is -1 and port
 * zero while unbound. open binds both families at fixed, the --port flag (0 for any),
 * failing only when IPv4 fails; rebind binds them again, each closing its socket first
 * so it can keep its port, then taking fixed, else the current port, else an ephemeral
 * one. bind_at binds the standalone netcheck's sockets at bind's address and port, or
 * only its family's when it names one. */
int magic_socket_fd(enum netaddr_slot slot);
uint16_t magic_socket_port(enum netaddr_slot slot);
int magic_socket_open(uint16_t fixed);
void magic_socket_rebind(void);
uint16_t magic_socket_fixed_port(void);
void magic_socket_close_all(void);
/* Update UDP don't-fragment options from the self node and the environment override. */
void magic_socket_pmtu_config(const struct netmap *nm);
bool magic_socket_pmtu_enabled(void);
/* Whether the loop lent the socket f watches to the bulk pipeline (magic_pipe_lend). */
int magic_socket_lent(const struct loop_fd *f);

/* magic_udp.c: batched UDP. ready reads the socket; offload applies the offload knobs
 * to a newly bound socket; knobs reads them from the self node's attributes; close sends
 * what is queued and returns the buffer's pages. */
void magic_udp_ready(struct loop_fd *fd, uint32_t events);
void magic_udp_rx_reset(enum netaddr_slot slot);
#ifndef UTS_OMIT_CLIENTMETRICS
void magic_udp_send_error(int relayed);
#else
static inline void magic_udp_send_error(int relayed)
{
    (void)relayed;
}
#endif
void magic_udp_close(void);
void magic_udp_offload(enum netaddr_slot slot);
void magic_udp_knobs(const struct netmap *nm, const struct nm_node *self);
/* Queue p's packet for its best UDP path when pkt is a transmit slot: 0 queued, 1 when
 * it must go now. derp: a DERP copy already went out. The caller checked that the
 * network is up. */
int magic_tx_queue(struct path *p, const uint8_t *pkt, size_t n, int derp);
/* Whether p lies in the UDP receive buffer, which WireGuard may decrypt in place. */
int magic_rx_writable(const uint8_t *p);
/* magic_report.c. report sends NetInfo and, when they changed, endpoints upward
 * through the callbacks init keeps from magic_init; reset forgets them and the endpoint
 * tracker's cache. */
void magic_report_init(const struct magic_cb *cb);
void magic_netcheck_history(const struct netcheck_result *r);
void magic_netcheck_history_reset(void);
/* The last stored report: a region's latency in microseconds (0 for none), and which
 * families STUN measured and whether any region has a latency. */
enum magic_check_measured {
    MAGIC_MEASURED_V4 = 1 << NETADDR_V4,
    MAGIC_MEASURED_V6 = 1 << NETADDR_V6,
    MAGIC_MEASURED_ANY = 1 << NETADDR_SLOTS
};
uint32_t magic_last_latency(uint16_t region);
unsigned magic_last_measured(void);
enum {
    MAGIC_CHECK_INCREMENTAL_REGIONS = 3
};
size_t magic_check_regions(const struct netmap *m, uint16_t home,
                           const struct nm_region *out[MAGIC_CHECK_INCREMENTAL_REGIONS + 1]);
/* magic_netcheck_plan.c. plan fills probes with makeProbePlan's STUN probes for a round,
 * the initial plan when full or the last report has no latency, and returns their count.
 * target is nodeAddrPort for a due probe: 0 with p->to set, 1 with *host to resolve,
 * -1 when the node has no address for p's family. */
size_t magic_check_plan(const struct netmap *m, enum magic_check_round round, uint16_t home,
                        struct netcheck_probe probes[NETCHECK_PROBES]);
const struct nm_derp_node *magic_check_node(const struct netmap *m, const struct netcheck_probe *p);
int magic_check_target(const struct netmap *m, struct netcheck_probe *p, const char **host);
/* A probe's phase: waiting for its time, then for a lookup slot and its lookup. */
enum magic_probe_phase {
    MAGIC_PROBE_PLANNED,
    MAGIC_PROBE_QUEUED,
    MAGIC_PROBE_RESOLVING,
    MAGIC_PROBE_FIRED
};
/* magic_netcheck_dns.c. lookups resolves the queued probes of the table while lookup
 * slots last, and again as lookups end; each ends in magic_check_resolved (in
 * magic_netcheck.c) with the address, NULL for none, possibly before lookups returns.
 * cancel stops a probe's lookup, or takes it off the queue. */
void magic_check_lookups(struct netcheck_probe *probes, size_t n);
void magic_check_lookup_cancel(struct netcheck_probe *p);
void magic_check_no_address(const struct netcheck_probe *p, int error, const struct netaddr *server,
                            magic_check_log *log);
void magic_check_resolved(struct netcheck_probe *p, const struct netaddr *addr, int error,
                          const struct netaddr *server);
void magic_report(const struct netcheck_result *r);
void magic_report_reset(void);
/* The last advertised endpoints, and whether they are recent enough to offer
 * in a CallMeMaybe. */
int magic_endpoints_fresh(void);

#endif

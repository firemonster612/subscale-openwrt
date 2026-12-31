/* What every part of the engine shares: the packet buffer and the packets the engine builds
 * and sends, the WireGuard device engine_datapath.c runs for engine.c, and the netstack
 * glue. Each other part has its own header: engine_dns.h, engine_filter.h, engine_lan.h,
 * engine_masq.h, engine_ping_peerapi.h, engine_routes.h and engine_tsmp.h. */
#ifndef SUBSCALE_ENGINE_INTERNAL_H
#define SUBSCALE_ENGINE_INTERNAL_H
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "netmap/netmap.h"
#include "proto/packet.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The netmap the data plane runs with, or NULL while it is stopped. */
const struct netmap *engine_running_map(void);
/* The key of the peer whose accepted routes hold ip (longest prefix), or NULL. */
const struct node_public *engine_route_peer(const struct netaddr *ip);
/* Room for one outgoing IP packet of up to TUN_MTU bytes, ahead of encryption. */
uint8_t *engine_ip_buffer(void);
/* Encrypt the n-byte packet the engine built in engine_ip_buffer() to peer; n 0 sends
 * nothing. As tstun.InjectOutbound, it skips the outbound packet filter but records UDP and
 * SCTP return flows: netstack's packets, pings, TSMP pongs and rejects. */
void engine_send_ip(const struct node_public *peer, size_t n);
/* engine_send_ip for q, parsed from engine_ip_buffer(), or holding only its length and
 * proto 0 when undecodable; masquerading rewrites q's addresses. */
void engine_send_packet(const struct node_public *peer, struct packet *q);
/* The IP header engine_build_ip writes: no IPv4 options, TTL or hop limit 64. */
struct engine_ip {
    const uint8_t *src, *dst;
    uint32_t flow; /* IPv6 flow label */
    int family;
    uint16_t id;   /* IPv4 identification */
    uint16_t frag; /* IPv4 flags and fragment offset; a fragment gets no transport checksum */
    uint8_t proto; /* IPv6: the next header */
};
/* Build in engine_ip_buffer() the packet of header and the len payload bytes, with the
 * transport checksum of ICMP, UDP or TCP. payload may already sit where the packet carries
 * it, packet_ip_header_len(family) bytes into engine_ip_buffer(). Returns the packet's
 * length, or 0, building nothing, when it would exceed TUN_MTU. */
size_t engine_build_ip(const struct engine_ip *header, const uint8_t *payload, size_t len);
/* Inject a locally generated response into the TUN, before the packet filter; n 0 injects
 * nothing. */
void engine_inject_ip(size_t n);
/* engine.c: engine_cb.peerapi_port, or 0 without it. */
uint16_t engine_peerapi_port(const struct netaddr *local);

/* Only the exit preferences needed to rebuild OS routes on link changes. */
struct engine_exit_config {
    bool selected, allow_lan;
};
struct magic_src;
/* engine.c configures the data plane that engine_datapath.c runs. */
struct engine_state {
    const struct engine_cb *cb;
    const struct netmap *nm;
    const struct ipn_prefs *prefs; /* the netmap's prefs, for rebuilds on link changes */
    struct engine_exit_config exit;
    struct loop_fd tun;
    struct loop_timer status_timer;
    unsigned live_peers, live_derps, told_peers, told_derps;
    uint8_t running, told, told_router;
    struct node_private key;
};
extern struct engine_state engine;
/* engine.c: tell engine_cb.status when WireGuard's count of peers with a live handshake
 * changes. */
void engine_report_live_peers(unsigned live);
/* engine_datapath.c owns the WireGuard device: engine_wg and its peers by slot. */
extern struct wg engine_wg;
extern struct wg_peer engine_peers[NETMAP_MAX_PEERS];
/* A new device for a new node key; no session of the old key carries over. */
void engine_wg_peer_session(void *ctx, const struct wg_session *session,
                            enum wg_session_state state);
void engine_wg_restart(const struct node_private *node_priv);
/* Stop sending on current keys and stop the timer, keeping receive keys for a restart. */
void engine_wg_stop(void);
void engine_wg_close(void);
/* The slot of p, one of engine_peers. */
size_t engine_wg_slot(const struct wg_peer *p);
/* Fire WireGuard's timer once before the loop next waits; the TUN and magicsock receive
 * callbacks. */
void engine_wg_changed(void);
void engine_tun_ready(struct loop_fd *f, uint32_t events);
/* Size the cipher helpers and the bulk pipeline for UTS_LEVEL; stop them all. */
void engine_workers_init(void);
void engine_workers_close(void);
#if WG_CRYPTO_WORKERS
/* magicsock's receive callback for a UDP train of stride-sized WireGuard messages. */
int engine_on_train(const struct magic_src *src, uint8_t *buf, size_t len, size_t stride);
#endif
void engine_on_recv(const struct magic_src *src, uint8_t *pkt, size_t n);
void engine_on_sent(const struct node_public *peer, size_t n);
/* Reconfig replaces self's netstack addresses or clears them for NULL.
 * Input takes an intercepted packet after WireGuard's inbound filter or
 * before the outbound filter for traffic terminated on this host. */
#ifndef UTS_OMIT_NETSTACK
/* engine_forward_identity for each forwarder. */
int engine_tcp_forward_identity(struct netaddr *addr);
int engine_udp_forward_identity(struct netaddr *addr);
/* A forwarder's flow table seen by the sharing rules: whether slot i is live, and if so its
 * client and the engine_forward_born value it was opened with. */
typedef int engine_forward_flow_fn(unsigned i, struct netaddr *client, uint32_t *born);
/* A new value for each opened flow; a later flow has a later one. */
uint32_t engine_forward_born(void);
/* The live flows of n whose client has client's IP. */
unsigned engine_forward_held(unsigned n, engine_forward_flow_fn *flow,
                             const struct netaddr *client);
/* The flow a full table of n gives up for a new one from client: the oldest flow of the
 * client holding the most, if that client holds at least two more than client; else -1. */
int engine_forward_victim(unsigned n, engine_forward_flow_fn *flow, const struct netaddr *client);
int engine_tcp_forward_input(const struct packet *q);
void engine_tcp_forward_clear(void);
int engine_udp_forward_input(const struct packet *q);
void engine_via_reconfig(const struct ipn_prefs *prefs);
int engine_via_advertised(const struct netaddr *via);
int engine_via_target_allowed(const struct netaddr *via);
void engine_udp_forward_clear(void);
int engine_subnet_ping_input(const struct packet *q);
int engine_subnet_ping_local(const struct packet *q);
void engine_subnet_ping_clear(void);
void engine_netstack_init(const char *tun);
int engine_netstack_reconfig(const struct netmap *nm);
int engine_netstack_wants(const struct packet *q);
int engine_netstack_local(const struct packet *q);
void engine_netstack_input(const struct packet *q);
void engine_netstack_peer_input(const struct packet *q);
void engine_netstack_close(void);
int engine_loopback_output(const struct packet *q, size_t n);
void engine_loopback_clear(void);
#else
static inline void engine_via_reconfig(const struct ipn_prefs *prefs)
{
    (void)prefs;
}
static inline void engine_netstack_init(const char *tun)
{
    (void)tun;
}
static inline int engine_netstack_reconfig(const struct netmap *nm)
{
    (void)nm;
    return 0;
}
static inline int engine_netstack_wants(const struct packet *q)
{
    (void)q;
    return 0;
}
static inline int engine_netstack_local(const struct packet *q)
{
    (void)q;
    return 0;
}
static inline void engine_netstack_peer_input(const struct packet *q)
{
    (void)q;
}
static inline void engine_netstack_input(const struct packet *q)
{
    (void)q;
}
static inline void engine_netstack_close(void)
{
}
#endif
#endif

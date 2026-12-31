/* engine: the data plane. TUN packets pass the filter hook and WireGuard on
 * their way to magicsock and back, and the netmap configures WireGuard peers,
 * the router and magicsock. After /src/tailscale/wgengine/userspace.go. One
 * instance per daemon, so the state is a static singleton and calls take no
 * handle. ipn calls down into it; it reports through engine_cb. */
#ifndef SUBSCALE_ENGINE_H
#define SUBSCALE_ENGINE_H
#include "base/key.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"

struct conn;
struct conn_listener;

struct engine_cb {
    /* wgengine.Status as LocalBackend reads it: peers with a completed
     * handshake and active DERP regions. Called from its own loop timer,
     * never from inside an engine call. */
    void (*status)(unsigned live_peers, unsigned live_derps);
    void (*peer_session)(const char *stable_id, const char *state, const struct gotime *at);
    /* magicsock's endpoints and NetInfo JSON, for control. */
    void (*endpoints)(const struct tailcfg_endpoint *eps, size_t n);
    void (*netinfo)(const char *json);
    /* The PeerAPI listener port of a local Tailscale address, 0 when none; may be NULL.
     * TSMP pongs carry it, as tstun.Wrapper.PeerAPIPort. */
    uint16_t (*peerapi_port)(const struct netaddr *local);
#ifndef UTS_OMIT_DRIVE
    struct conn *(*drive_accept)(struct conn_listener *listener, const struct netaddr *peer);
#endif
};

/* Opens the TUN and its router (tun NULL skips both, as userspace-networking)
 * and magicsock's UDP port. Returns 0, or -1 after logging. */
int engine_init(const char *tun, uint16_t port, const struct engine_cb *cb);
/* LocalBackend.authReconfig: WireGuard peers, router routes, the filter and
 * magicsock from nm and prefs (RouteAll accepts peers' subnet routes; ShieldsUp
 * applies at once and entering it discards flow state). nm NULL, or a key that
 * is not nm's self node, unconfigures it all; prefs may then be NULL. nm must
 * stay published until the next call. */
void engine_reconfig(const struct netmap *nm, const struct node_private *node_priv,
                     const struct ipn_prefs *prefs);
struct conn;
typedef struct conn *quad100_web_accept_fn(const struct netaddr *peer);
#ifndef UTS_OMIT_WEBCLIENT
void engine_quad100_web_set(quad100_web_accept_fn *accept);
#else
static inline void engine_quad100_web_set(quad100_web_accept_fn *accept)
{
    (void)accept;
}
#endif
#ifndef UTS_OMIT_SERVE
/* Update the local routes after Serve registers a different set of VIP addresses. */
void engine_vip_routes_changed(void);
#else
static inline void engine_vip_routes_changed(void)
{
}
#endif
/* UpdateNetmapDelta: nm, as engine_reconfig last took it, changed only as c, which
 * netmap_changes_narrow accepts. WireGuard peers, routes, the filter and DNS stay; magicsock
 * takes the peers' new paths. Does nothing unless the engine runs with nm. */
void engine_netmap_changed(const struct netmap *nm, const struct netmap_changes *c);
/* Profile changes discard all per-profile state, including established return flows. */
void engine_reset(void);
/* LocalAPI's bounded asynchronous ping. The callback borrows result during
 * the call, and runs once unless the ping expires after 10 s or is cancelled; with
 * every request slot busy it runs at once with an error. nm is the current IPN map,
 * even when the data plane is stopped. Cancel by ctx before reusing a disconnected
 * client's storage. */
enum {
    ENGINE_PING_MAX_SIZE = 65467
};
struct engine_ping_result {
    char ip[NETADDR_TEXT_MAX], node_ip[NETADDR_TEXT_MAX], node_name[256], err[256],
        endpoint[NETADDR_PORT_TEXT_MAX], derp_code[64];
    char peer_relay[64];  /* PeerRelay: ip:port:vni:N of a relayed reply */
    char peerapi_url[64]; /* PeerAPIURL: the base a peerapi ping reached */
    uint64_t latency_us;
    uint16_t derp_region, peerapi_port;
    uint8_t local;
};
/* tailcfg.PingType. */
enum engine_ping_type {
    ENGINE_PING_TSMP,
    ENGINE_PING_DISCO,
    ENGINE_PING_ICMP,
    ENGINE_PING_PEERAPI,
    ENGINE_PING_UNKNOWN /* any other text: as the reference, the ping waits for cancellation */
};
/* The type the n bytes of text spell, or ENGINE_PING_UNKNOWN. */
enum engine_ping_type engine_ping_type_parse(const char *text, size_t n);
/* The spelling of a known type. */
const char *engine_ping_type_name(enum engine_ping_type type);
void engine_ping(const struct netmap *nm, const struct netaddr *ip, enum engine_ping_type type,
                 int size, void (*done)(void *, const struct engine_ping_result *), void *ctx);
void engine_ping_cancel(void *ctx);
#ifndef UTS_OMIT_ROUTECHECK
struct magic_addr;
/* Start a Disco probe, or return 0 for an immediate ping result with an error. */
int engine_routecheck_ping(const struct netmap *nm, const struct netaddr *ip,
                           void (*pong)(void *, const struct magic_addr *, uint64_t), void *ctx);
#endif
/* Exact assigned address owner first, then the peer owning an accepted route, as
 * PeerForIP. For routing only; who a source is: netmap_source_node.
 * Ingress validates the same owner against the authenticated WireGuard peer. */
const struct nm_node *engine_peer_for_ip(const struct netmap *map, const struct netaddr *ip);
/* Stateless ACL probe, including the installed local destination set and shields. */
int engine_tcp_allowed(const struct netaddr *src, const struct netaddr *dst);
/* Capture is off until a LocalAPI reader attaches. An inbound packet's dnat address,
 * if present, precedes the masquerade rewrite and is in network byte order. */
enum engine_capture_path {
    ENGINE_CAPTURE_LOCAL = 0,
    ENGINE_CAPTURE_PEER = 1,
    ENGINE_CAPTURE_TO_LOCAL = 2,
    ENGINE_CAPTURE_TO_PEER = 3,
};
typedef void engine_capture_fn(enum engine_capture_path path, const uint8_t *ip, size_t n,
                               const uint8_t *dnat);
#ifndef UTS_OMIT_CAPTURE
void engine_capture_set(engine_capture_fn *sink);
#else
static inline void engine_capture_set(engine_capture_fn *sink)
{
    (void)sink;
}
#endif
/* Capture rejection history independently of the running WireGuard configuration. */
struct json_w;
/* Request the engine status callback on the loop, as wgengine.RequestStatus. */
void engine_request_status(void);
void engine_ipn_status(struct json_w *w);
/* A peer's WireGuard counters, as wgengine's PeerStatusLite: ciphertext bytes either way
 * and the last completed handshake as a loop_now instant. in_engine says whether
 * wireguard-go would hold the peer (status's InEngine); without it all are zero, as
 * wireguard-go has no peer before first use and after it idles away. */
struct engine_peer_io {
    uint64_t rx, tx, handshake;
    int in_engine;
};
struct engine_peer_io engine_peer_io(const struct node_public *peer);
void engine_write_peer_session(struct json_w *w, const char *id, const char *state,
                               const struct gotime *time);
void engine_write_peer_sessions(struct json_w *w);
#ifndef UTS_OMIT_CONNREJECT
void engine_connreject_configure(const struct netmap *nm);
void engine_connreject_json(struct json_w *w);
/* Streams each direction in insertion order. Entries updated or evicted after
 * start may disappear, and entries newer than the starting sequence are skipped. */
struct engine_connreject_cursor {
    uint64_t last, after;
    uint8_t phase;
};
void engine_connreject_start(struct engine_connreject_cursor *c);
int engine_connreject_step(struct json_w *w, struct engine_connreject_cursor *c);
#else
static inline void engine_connreject_configure(const struct netmap *nm)
{
    (void)nm;
}
#endif
/* Replace addr, a local kernel endpoint of a flow forwarded for a tailnet client over proto
 * (PROTO_TCP or PROTO_UDP), with the client's IP and port 0. Returns 1, or 0 leaving addr
 * as it is, as always without netstack. */
#ifndef UTS_OMIT_NETSTACK
int engine_forward_identity(struct netaddr *addr, uint8_t proto);
#else
static inline int engine_forward_identity(struct netaddr *addr, uint8_t proto)
{
    (void)addr;
    (void)proto;
    return 0;
}
#endif
/* Resolve a peer DNS query using this node's OS resolver/default forwarders. */
int engine_peer_dns(const uint8_t *query, size_t n, void (*done)(void *, const uint8_t *, size_t),
                    void *ctx);
/* Drop ctx's engine_peer_dns query, if it is still running: done will not be called. */
void engine_peer_dns_cancel(void *ctx);
void engine_close(void);
#endif

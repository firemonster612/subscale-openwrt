/* magicsock: carries WireGuard packets to peers over UDP or DERP and finds the
 * best path with disco, after /src/tailscale/wgengine/magicsock. One instance
 * per daemon, so the state is a static singleton and calls take no handle.
 * The engine calls down into it and hears back through magic_cb. */
#ifndef SUBSCALE_MAGICSOCK_H
#define SUBSCALE_MAGICSOCK_H
#include "base/key.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/udp_batch.h"
#include "netmap/netmap.h"
#include "tailcfg/tailcfg.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"

/* A path to a peer, Go's epAddr: a UDP address, through a peer relay when vni is
 * nonzero (relay servers allocate VNIs from 1), or DERP as 127.3.3.40:<region>. */
struct magic_addr {
    struct netaddr ap;
    uint32_t vni;
};
/* Where a packet came from: a UDP address, or DERP as 127.3.3.40:<region>
 * (tailcfg.DerpMagicIPAddr) together with the sender's node key. vni is the
 * Geneve VNI of a packet that came through a peer relay, else 0. */
struct magic_src {
    struct netaddr addr;
    const struct node_public *derp_node; /* NULL for UDP */
    uint32_t vni;
};

typedef void magic_capture_fn(const struct magic_src *src, const uint8_t *plain, size_t n);
#ifndef UTS_OMIT_CAPTURE
void magic_capture_set(magic_capture_fn *sink);
#else
static inline void magic_capture_set(magic_capture_fn *sink)
{
    (void)sink;
}
#endif

struct magic_cb {
    /* A packet for WireGuard, writable in place and valid during the call. */
    void (*recv)(const struct magic_src *src, uint8_t *pkt, size_t n);
    /* The advertised endpoint set changed, as Conn's EndpointsFunc. */
    void (*endpoints)(const struct tailcfg_endpoint *eps, size_t n);
    /* NetInfo changed beyond latency (NetInfo.BasicallyEqual); JSON object. */
    void (*netinfo)(const char *json);
    /* The number of active DERP regions changed, including regions dialing or retrying. */
    void (*derps)(unsigned active);
    void (*ports)(uint16_t ipv4, uint16_t ipv6);
    /* Optional: a path took n bytes of WireGuard messages to peer (a send's success, as
     * Conn.Send returns it), reported once the result is known: at once, at magic_flush,
     * or when the pipeline's sender finishes. Failed sends are never reported. */
    void (*sent)(const struct node_public *peer, size_t n);
#if WG_CRYPTO_WORKERS
    int (*train)(const struct magic_src *, uint8_t *, size_t, size_t);
#endif
};

/* Binds UDP on port (0 picks one) for IPv4 and IPv6 and makes the disco key.
 * Returns 0, or -1 with errno; IPv6 failing alone is not an error. */
int magic_init(uint16_t port, const struct magic_cb *cb);
const struct disco_public *magic_disco_public(void);
/* The bound UDP ports, IPv4 then IPv6, as magic_init chose them (0 if a family is unbound).
 * Endpoints may advertise NAT-translated ports instead. */
void magic_ports(uint16_t ports[NETADDR_SLOTS]);
/* Borrow the last advertised endpoint set until the next report. */
const struct tailcfg_endpoint *magic_endpoints(size_t *n);
/* Copy up to TAILCFG_MAX_ENDPOINTS configured addresses and request a report. */
void magic_set_static_endpoints(const struct netaddr *endpoints, size_t n);
/* Whether control's map poll is up (health.GetInPollNetMap). Without it peers cannot
 * learn a new home DERP region, so netcheck keeps the current one once it has one. */
void magic_set_control(int connected);
#ifndef UTS_OMIT_HEALTH
/* Update the tracker's run state after a control or prefs event. */
void magic_derp_health_check(int poll_ready, int want_running, int show_server_errors);
#else
static inline void magic_derp_health_check(int poll_ready, int want_running, int show_server_errors)
{
    (void)poll_ready;
    (void)want_running;
    (void)show_server_errors;
}
#endif
/* Current home DERP and recent minimum region latency, in microseconds. */
uint16_t magic_preferred_derp(void);
uint32_t magic_region_latency(uint16_t region);
/* A WireGuard send within magicsock's session activity timeout. */
int magic_peer_active(const struct node_public *peer);
/* The loop_now instant of the last WireGuard send to peer (populatePeerStatus's
 * lastSendExt, LastWrite), 0 for none. */
uint64_t magic_peer_last_write(const struct node_public *peer);
#if WG_CRYPTO_WORKERS
/* Whether peer's best path is a direct UDP address, so its packets may go as one bulk group. */
int magic_peer_direct(const struct node_public *peer);
/* For the bulk pipeline (src/pipe), which sends and reads a direct peer's UDP on threads of
 * its own. A target is where a peer's groups go: its best direct address and the socket, with
 * that socket's segmentation settings, and the peer by key, never by pointer. target fills
 * one and notes the send on the path, or returns 0 when peer has no direct path or packets wait
 * in magicsock's queue; sent counts a group's outcome: count packets, sent of them going out
 * with bytes, or error. failed applies a send error to the peer's path, if it still has one,
 * once the pipeline is no longer draining or retiring. */
struct loop_fd;
struct magic_pipe_target {
    struct netaddr addr;
    int fd, gso, sentinel;
    struct node_public peer;
};
int magic_pipe_target(const struct node_public *peer, struct magic_pipe_target *target);
void magic_pipe_sent(const struct magic_pipe_target *to, unsigned count, unsigned sent,
                     unsigned bytes, int error);
void magic_pipe_failed(const struct magic_pipe_target *to, int error);
/* Segmentation failed on the sender. Disable it if to still names the current socket. */
void magic_pipe_disable_gso(const struct magic_pipe_target *to);
/* Whether addr is peer's best path and direct. */
int magic_pipe_direct(const struct wg_peer *peer, const struct netaddr *addr);
/* The loop's watch of the UDP socket for addr's family. lend stops the loop reading it, or
 * returns -1, so the pipeline's reader may; give_back resumes. */
struct loop_fd *magic_pipe_watch(const struct netaddr *addr);
int magic_pipe_lend(struct loop_fd *socket);
void magic_pipe_give_back(struct loop_fd *socket);
/* Received from addr on a lent socket: count notes a train of packets totalling bytes; fallback
 * hands magicsock buf[0, n), stride-byte datagrams that are not the stream's. */
void magic_pipe_count(const struct netaddr *addr, unsigned packets, size_t bytes);
void magic_pipe_fallback(const struct netaddr *addr, uint8_t *buf, size_t n, size_t stride);
#endif
/* On the loop, account for one UDP read. A negative drop count means no ancillary value. */
void magic_udp_rx_metrics(int family, int64_t drops, int error);
/* Text of a magic_addr: ip:port, with ":vni:N" for a peer relay path. */
enum {
    MAGIC_ADDR_TEXT = 64
};
void magic_addr_format(const struct magic_addr *a, char out[MAGIC_ADDR_TEXT]);
/* populatePeerStatus: the trusted UDP path recent sends use, as CurAddr when direct
 * or PeerRelay through a relay; both empty while DERP carries the traffic. */
void magic_peer_path(const struct node_public *peer, char cur_addr[MAGIC_ADDR_TEXT],
                     char peer_relay[MAGIC_ADDR_TEXT]);
/* Consume a borrowed monitor delta on the event loop; rules do not affect sockets. */
void magic_network_change(const struct netlink_change *change);
/* Conn.SetPrivateKey plus SetNetworkMap/SetDERPMap. Either NULL stops the
 * data plane: DERP closes and sends fail. A cached map may seed the home DERP
 * before netcheck runs. magicsock reads nm again between
 * calls, so nm must stay published until the next call. */
void magic_set_config(const struct node_private *node_priv, const struct netmap *nm);
/* UpdateNetmapDelta: the netmap magic_set_config last took changed only as c, which
 * netmap_changes_narrow accepts, so only those peers' paths and DERP homes need updating. */
void magic_netmap_changed(const struct netmap_changes *c);
/* Sends a WireGuard packet to a netmap peer, choosing UDP and/or DERP as
 * endpoint.send does. Returns 0 if a path took it, -1 otherwise. A packet built in
 * a transmit slot takes UDP only at the next magic_flush, so the slot must stay
 * untouched until then; DERP copies and failures known at once are not deferred. */
int magic_send(const struct node_public *peer, const uint8_t *pkt, size_t n);
/* Transmit slots, each one WireGuard message, that magic_flush sends together. */
enum {
    MAGIC_TX_BATCH = UDP_BATCH_DGRAMS,
    MAGIC_TX_SLOT = WG_PACKET_SIZE
};
uint8_t *magic_tx_slot(unsigned i);
/* Send the queued packets: per address with UDP segmentation, one sendmmsg per family. */
void magic_flush(void);
#if WG_CRYPTO_WORKERS
/* Lend the queued batch to a helper for one socket send when all eligible slots go to one
 * direct address. Only the TUN callback submits, and its magic_tx_end ends the send. */
int magic_submit_bulk(unsigned eligible);
/* Send what is queued, ending any lent send, and go back to the first slot set. */
void magic_tx_end(void);
#else
static inline void magic_tx_end(void)
{
    magic_flush();
}
#endif
/* HandleDiscoKeyAdvertisement: peer, through its own WireGuard session, advertised disco
 * as its disco key (TSMP 'a'). A new key becomes the one disco uses for the peer. */
void magic_tsmp_disco_key(const struct node_public *peer, const struct disco_public *disco);
/* Confirm a WireGuard-only peer's UDP path after WireGuard authentication. */
void magic_recv_activity(const struct node_public *peer, const struct magic_src *src);
/* Sends straight back to where src came from, for WireGuard cookie replies. */
void magic_reply(const struct magic_src *src, const uint8_t *pkt, size_t n);
/* One user ping; first reply wins. Cancellation removes every candidate's
 * callback before ctx can be reused. size is the disco UDP payload, 0 minimum, at most
 * DISCO_MAX_PACKET. */
void magic_ping(const struct node_public *peer, int size,
                void (*reply)(void *ctx, const struct magic_addr *via, uint64_t latency_us),
                void *ctx);
#ifndef UTS_OMIT_ROUTECHECK
void magic_routecheck_ping(const struct node_public *peer,
                           void (*reply)(void *, const struct magic_addr *, uint64_t), void *ctx);
#endif
void magic_ping_cancel(void *ctx);
/* Whether a is 127.3.3.40:<region>, a DERP region standing in for a peer address. */
int magic_is_derp(const struct netaddr *a);
uint16_t magic_peer_derp_route(const struct node_public *node);
/* After the main loop stops, close sockets and finish bounded lease deletion. */
void magic_close(void);
#endif

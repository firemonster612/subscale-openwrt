/* magicsock core: the UDP sockets, receive dispatch, sending and the netlink
 * network-change handling. Path selection is ported from Tailscale wgengine/magicsock
 * (endpoint.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "magic/magicsock.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "magic/magic_debug.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_netlog.h"
#include "magic/magic_path.h"
#include "magic/netcheck.h"
#include "metrics/metrics.h"
#include "netlog/netlog.h"
#include "netmap/netmap.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h> // IWYU pragma: keep -- struct iovec; musl defines it in bits/alltypes.h.

/* magicsock.Conn's own state. */
static struct {
    const struct netmap *nm; /* magic_set_config's, or magic_check_start's */
    struct magic_identity id;
    const struct magic_cb *cb; /* recv and ports; magic_derp.c and magic_report.c keep the rest */
    uint64_t last_activity;    /* last WireGuard send, ms, for idle re-STUN */
    uint8_t network_up;        /* the last netlink change left an interface up */
    magic_check_done *check_done; /* magic_check_start's caller, and its context */
    void *check_ctx;
} conn;

/* tailcfg.DerpMagicIPAddr, with the port assigned by the caller. */
static const struct netaddr derp_ip = {.family = AF_INET, .ip = {127, 3, 3, 40}};

struct netaddr magic_derp_addr(uint16_t region)
{
    struct netaddr a = derp_ip;
    a.port = region;
    return a;
}
int magic_is_derp(const struct netaddr *a)
{
    return netaddr_ip_equal(a, &derp_ip);
}
/* The metrics path of a packet over UDP to or from a: direct or a peer relay, by family. */
static enum metric_path udp_path(const struct magic_addr *a)
{
    return (a->vni ? METRIC_PATH_RELAY4 : METRIC_PATH_IPV4) + (a->ap.family == AF_INET6);
}
/* packetLooksLike's Geneve half: 1 when p carries a peer relay's Geneve header, which
 * sets src->vni and *control; 0 when it does not; -1 to drop a VNI no relay assigns.
 * A disco-protocol header around something that is not disco is naked WireGuard. */
static int geneve_input(struct magic_src *src, int *control, const uint8_t *p, size_t n)
{
    struct geneve_header h = {0};
    if (n < GENEVE_FIXED_HEADER_SIZE || p[0] & 0xc0 || p[1] & 0x3f || p[7] ||
        geneve_decode(&h, p, n))
        return 0;
    int disco = h.protocol == GENEVE_PROTOCOL_DISCO;
    if (disco ? !disco_is_packet(p + GENEVE_FIXED_HEADER_SIZE, n - GENEVE_FIXED_HEADER_SIZE)
              : h.protocol != GENEVE_PROTOCOL_WIREGUARD)
        return 0;
    if (!h.vni)
        return -1;
    src->vni = h.vni;
    *control = disco && h.control;
    return 1;
}
#if WG_CRYPTO_WORKERS
int magic_pipe_direct(const struct wg_peer *peer, const struct netaddr *addr)
{
    const struct path *p = magic_path_find(&peer->public_key);
    return p && !p->wireguard_only && !p->expired && magic_best_direct(p, loop_now()) &&
        netaddr_equal(&p->best.addr.ap, addr);
}
void magic_pipe_count(const struct netaddr *addr, unsigned packets, size_t bytes)
{
    magic_netlog_receive(&(struct magic_src){.addr = *addr}, packets, bytes);
    metrics_count_rx_batch(udp_path(&(struct magic_addr){.ap = *addr}), packets, bytes);
}
void magic_pipe_sent(const struct magic_pipe_target *to, unsigned count, unsigned sent,
                     unsigned bytes, int error)
{
    struct magic_addr addr = {.ap = to->addr};
    metric_change(SEND_DATA, count);
    metrics_count_tx_batch(udp_path(&addr), sent, bytes);
    if (!error)
        netlog_physical(&to->peer, &to->addr, sent, bytes, 0);
    if (bytes)
        magic_wireguard_sent(&to->peer, bytes);
    if (error) {
        metric_change(SEND_UDP_ERROR, count - sent);
        metrics_add(METRIC_DROP_OUT_ERROR, count - sent);
    }
}
void magic_pipe_failed(const struct magic_pipe_target *to, int error)
{
    struct path *p = magic_path_find(&to->peer);
    if (p)
        magic_udp_sent(p, &(struct magic_addr){.ap = to->addr}, 0, error);
}
int magic_pipe_target(const struct node_public *peer, struct magic_pipe_target *target)
{
    struct path *p = magic_path_find(peer);
    uint64_t now = loop_now();
    if (!MAGIC_UDP_ENABLED || !conn.network_up || !conn.id.have_key || !p || p->expired ||
        p->wireguard_only || !magic_best_direct(p, now))
        return 0;
    *target = (struct magic_pipe_target){.addr = p->best.addr.ap, .peer = *peer};
    if (!magic_udp_pipe_target(target))
        return 0;
    magic_path_touch(p, now);
    magic_note_send(p, now);
    conn.last_activity = now;
    return 1;
}
int magic_peer_direct(const struct node_public *peer)
{
    const struct path *p = magic_path_find(peer);
    return MAGIC_UDP_ENABLED && p && magic_best_direct(p, loop_now());
}
int magic_train(const struct magic_src *src, uint8_t *pkt, size_t n, size_t stride)
{
    if (n <= stride || !conn.id.have_key || !conn.cb->train || !conn.cb->train(src, pkt, n, stride))
        return 0;
    magic_netlog_receive(src, (unsigned)((n + stride - 1) / stride), n);
    for (size_t off = 0; off < n; off += stride)
        metrics_count_rx(udp_path(&(struct magic_addr){src->addr, 0}),
                         n - off < stride ? n - off : stride);
    return 1;
}
#endif
void magic_input(const struct magic_src *src, const uint8_t *pkt, size_t n)
{
    if (!conn.id.have_key)
        return;
    struct magic_src from = *src;
    int control = 0, geneve = src->derp_node ? 0 : geneve_input(&from, &control, pkt, n);
    if (geneve < 0)
        return;
    if (geneve) {
        pkt += GENEVE_FIXED_HEADER_SIZE;
        n -= GENEVE_FIXED_HEADER_SIZE;
    }
    /* Only relay servers set the control bit, around their handshake messages. */
    if (control) {
        magic_relay_control(&from, pkt, n);
        return;
    }
    if (magic_disco_input(&from, pkt, n))
        return;
    uint8_t *wg = (uint8_t *)pkt; /* a UDP receive is ours to write in place */
    if (!magic_rx_writable(pkt)) {
        if (n > SOCK_RX_SIZE)
            return;
        wg = memmove(sock_rx_borrow(), pkt, n);
    }
    metrics_count_rx(
        src->derp_node ? METRIC_PATH_DERP : udp_path(&(struct magic_addr){src->addr, from.vni}), n);
    magic_netlog_receive(&from, 1, n + (geneve ? GENEVE_FIXED_HEADER_SIZE : 0));
    conn.cb->recv(&from, wg, n);
}
/* One datagram of an optional header and a body, so Geneve framing needs no copy. */
static int udp_sendv(const struct netaddr *to, const uint8_t *head, size_t nhead, const uint8_t *p,
                     size_t n)
{
    if (!conn.network_up) {
        errno = ENETDOWN;
        return -1;
    }
    magic_flush(); /* queued WireGuard packets go first, in order */
    int fd = magic_socket_fd(netaddr_slot(to->family));
    if (fd < 0) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (!wg_lease_send_ready(NULL, to)) {
        errno = EAGAIN;
        magic_udp_send_error(nhead != 0);
        return -1;
    }
    union sockaddr_inet a;
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines iovec for <sys/uio.h> in bits/alltypes.h
    struct iovec vec[] = {{(void *)head, nhead}, {(void *)p, n}};
    struct msghdr msg = {.msg_name = &a,
                         .msg_namelen = netaddr_sockaddr(to, &a),
                         .msg_iov = nhead ? vec : vec + 1,
                         .msg_iovlen = nhead ? 2 : 1};
    for (;;) {
        ssize_t sent = sendmsg(fd, &msg, 0);
        if (sent >= 0)
            return 0;
        if (errno != EINTR) {
            magic_udp_send_error(nhead != 0);
            return -1;
        }
    }
}
int magic_udp_send(const struct netaddr *to, const uint8_t *p, size_t n)
{
    return udp_sendv(to, NULL, 0, p, n);
}
int magic_addr_send(const struct magic_addr *to, uint16_t protocol, int control, const uint8_t *p,
                    size_t n)
{
    if (!to->vni)
        return udp_sendv(&to->ap, NULL, 0, p, n);
    uint8_t head[GENEVE_FIXED_HEADER_SIZE];
    const struct geneve_header h = {
        .vni = to->vni, .protocol = protocol, .control = control, .vni_set = 1};
    if (geneve_encode(head, sizeof head, &h))
        return -1;
    return udp_sendv(&to->ap, head, sizeof head, p, n);
}
int magic_addr_equal(const struct magic_addr *a, const struct magic_addr *b)
{
    return a->vni == b->vni && netaddr_equal(&a->ap, &b->ap);
}
void magic_addr_format(const struct magic_addr *a, char out[MAGIC_ADDR_TEXT])
{
    size_t n = netaddr_format_port(&a->ap, out, MAGIC_ADDR_TEXT);
    if (a->vni)
        fmt(out + n, MAGIC_ADDR_TEXT - n, ":vni:%u", (unsigned)a->vni);
}
/* pingSizeToPktLen: a disco ping of size bytes plus IP, UDP and any Geneve header. */
uint32_t magic_ping_wire_len(uint32_t size, const struct magic_addr *to)
{
    return size + (to->ap.family == AF_INET ? 28 : 48) + (to->vni ? GENEVE_FIXED_HEADER_SIZE : 0);
}
/* isBadEndpointErr on Linux: only EHOSTUNREACH says the address is gone. */
static int bad_endpoint_error(int error)
{
    return error == EHOSTUNREACH;
}
/* sendAddr's outcome for a WireGuard packet on p's UDP path to: count it, or on a
 * bad endpoint error forget the path (noteBadEndpoint) unless another replaced it. */
void magic_udp_sent(struct path *p, const struct magic_addr *to, size_t n, int error)
{
    if (!error) {
        metrics_count_tx(udp_path(to), n);
        netlog_physical(&p->node, &to->ap, 1, n, 0);
    } else if (bad_endpoint_error(error) && magic_addr_equal(&p->best.addr, to))
        magic_path_bad_endpoint(p);
}
static int send_derp_data(uint16_t region, const struct node_public *peer, const uint8_t *pkt,
                          size_t n)
{
    int rc = magic_derp_send(region, peer, pkt, n);
    struct netaddr addr = magic_derp_addr(region);
    netlog_physical(peer, &addr, 1, n, 0);
    if (!rc)
        metrics_count_tx(METRIC_PATH_DERP, n);
    return rc;
}
/* endpoint.send: -1 when no path took the packet, 0 when one did, 1 when it waits in a
 * transmit slot for magic_flush. */
static int send_data(const struct node_public *peer, const uint8_t *pkt, size_t n)
{
    magic_join_bulk();
    metric_inc(SEND_DATA);
    if (!conn.network_up) {
        metric_inc(SEND_DOWN);
        return -1;
    }
    if (!conn.id.have_key)
        return -1;
    struct path *p = magic_path_get(peer);
    if (!p || p->expired)
        return -1;
    uint64_t now = loop_now();
    magic_path_touch(p, now);
    conn.last_activity = now;
    if (!MAGIC_UDP_ENABLED) {
        p->last_send_ext = now;
        uint16_t region = p->home_derp ? p->home_derp : p->derp_route;
        return region ? send_derp_data(region, &p->node, pkt, n) : -1;
    }
    if (p->wireguard_only) {
        magic_wireguard_addr(p, now);
        p->last_send_ext = now;
        if (!p->best.addr.ap.family)
            return -1;
        int rc = magic_udp_send(&p->best.addr.ap, pkt, n);
        magic_udp_sent(p, &p->best.addr, n, rc ? errno : 0);
        return rc;
    }
    /* addrForSendLocked: a trusted direct or relay path alone, else it and DERP. Until a
     * trusted direct path exists, look for one and for relay paths. */
    uint16_t derp = p->best.addr.ap.family && now <= p->trust_until ? 0 : p->home_derp;
    if (!magic_best_direct(p, now)) {
        magic_send_pings(p, now, 1);
        magic_relay_discover(p, now);
    }
    magic_note_send(p, now);
    if (!p->best.addr.ap.family && !derp)
        derp = p->derp_route;
    int rc = -1;
    if (derp)
        rc = send_derp_data(derp, &p->node, pkt, n);
    /* A packet in a transmit slot waits for magic_flush, which reports it; others go now. */
    int udp = p->best.addr.ap.family != 0;
    if (udp && !magic_tx_queue(p, pkt, n, !rc))
        return 1;
    if (udp) {
        /* The flush inside this send can invalidate p->best.addr. */
        struct magic_addr to = p->best.addr;
        int error = EAGAIN;
        if (wg_lease_send_ready(peer, NULL))
            error = magic_addr_send(&to, GENEVE_PROTOCOL_WIREGUARD, 0, pkt, n) ? errno : 0;
        else
            magic_udp_send_error(to.vni != 0);
        magic_udp_sent(p, &to, n, error);
        if (!error)
            rc = 0;
    }
    return rc;
}
void magic_wireguard_sent(const struct node_public *peer, size_t n)
{
    if (conn.cb && conn.cb->sent)
        conn.cb->sent(peer, n);
}
int magic_send(const struct node_public *peer, const uint8_t *pkt, size_t n)
{
    int rc = send_data(peer, pkt, n);
    if (rc < 0)
        metrics_add(METRIC_DROP_OUT_ERROR, 1);
    else if (!rc)
        magic_wireguard_sent(peer, n);
    return rc < 0 ? -1 : 0;
}
void magic_reply(const struct magic_src *src, const uint8_t *pkt, size_t n)
{
    if (src->derp_node)
        (void)magic_derp_send(src->addr.port, src->derp_node, pkt, n);
    else
        (void)magic_addr_send(&(struct magic_addr){src->addr, src->vni}, GENEVE_PROTOCOL_WIREGUARD,
                              0, pkt, n);
}
void magic_network_change(const struct netlink_change *change)
{
    magic_assert_no_send();
    conn.network_up = change->any_up;
    if (!change->any_up) {
        magic_netcheck_link_change(change);
        magic_derp_close_all(); /* SetNetworkUp retains the preferred region while offline. */
        return;
    }
    if (change->rebind) {
        metric_inc(REBIND);
        magic_socket_rebind();
        if (conn.cb->ports)
            conn.cb->ports(magic_socket_port(NETADDR_V4), magic_socket_port(NETADDR_V6));
        for (struct path *path = NULL; (path = magic_path_next(path));)
            magic_path_rebound(path);
        magic_derp_rebind(change);
    }
    magic_derp_set_home(magic_preferred_derp());
    /* Live rebinds retain discovery caches; the mapper checks gateway/source changes. */
    magic_netcheck_link_change(change);
}
int magic_init(uint16_t port, const struct magic_cb *cb)
{
    conn.cb = cb;
    magic_derp_init(cb);
    magic_report_init(cb);
    magic_disco_new_key();
    conn.network_up = 1;
    return magic_socket_open(port);
}

static size_t peer_count(const struct netmap *nm)
{
    size_t n = 0;
    for (const struct nm_node *p = nm ? netmap_first(nm, netmap_state(nm)->peers) : NULL; p;
         p = netmap_next(nm, p))
        n++;
    return n;
}

void magic_set_config(const struct node_private *node_priv, const struct netmap *nm)
{
    magic_assert_no_send();
    conn.nm = nm;
    metric_gauge(MAGIC_PEERS, peer_count(nm));
    int same_key =
        conn.id.have_key && node_priv && key_node_private_equal(&conn.id.priv, node_priv);
    if (!same_key) {
        /* SetPrivateKey: a new identity drops every DERP connection and path. */
        magic_derp_close_all();
        magic_derp_forget_home();
        magic_paths_clear();
    }
    if (!node_priv || !nm) {
        conn.id.have_key = 0;
        crypto_wipe(&conn.id.priv, sizeof conn.id.priv);
        magic_relay_config();
        magic_netcheck_stop();
        return;
    }
    conn.id.priv = *node_priv;
    key_node_public(&conn.id.pub, node_priv);
    conn.id.have_key = 1;
    magic_udp_knobs(nm, netmap_self(nm));
    magic_socket_pmtu_config(nm);
    magic_debug_history_update();
    magic_paths_refresh(loop_now());
    magic_relay_config();
    uint16_t home = netmap_cached_home(nm);
    if (home && home != magic_preferred_derp())
        magic_derp_set_home(home);
    magic_netcheck_config();
}
void magic_netmap_changed(const struct netmap_changes *c)
{
    magic_assert_no_send();
    const struct netmap *nm = conn.nm;
    if (!conn.id.have_key || !nm)
        return;
    for (const struct nm_node *n =
             c->what & NETMAP_CHANGED_PATHS ? netmap_first(nm, netmap_state(nm)->peers) : NULL;
         n; n = netmap_next(nm, n))
        for (unsigned i = 0; i < c->count; i++)
            if (n->id == c->ids[i]) {
                magic_debug_history_peer(n);
                magic_relay_peer(n);
            }
    /* As after a full map: stale endpoints of every path go now. */
    magic_paths_refresh(loop_now());
}
void magic_close(void)
{
    magic_set_config(NULL, NULL);
    magic_portmap_close();
    magic_icmp_close();
    magic_udp_close();
    magic_socket_close_all();
}

static void check_finished(const struct netcheck_result *result)
{
    conn.check_done(result, conn.check_ctx);
}
void magic_check_start(const struct netmap *map, enum magic_check_round round,
                       magic_check_done *done, void *ctx, magic_check_log *log)
{
    conn.network_up = 1;
    conn.nm = map;
    conn.check_done = done;
    conn.check_ctx = ctx;
    magic_netcheck_standalone(round, check_finished, log);
}
/* shouldDoPeriodicReSTUNLocked: only with peers and recent traffic. */
int magic_want_periodic_restun(void)
{
    const struct netmap *nm = conn.nm;
    return conn.id.have_key && nm && netmap_state(nm)->peers.first.off &&
        loop_now() - conn.last_activity <= MAGIC_SESSION_ACTIVE_TIMEOUT_MS;
}
const struct netmap *magic_netmap(void)
{
    return conn.nm;
}
const struct magic_identity *magic_identity(void)
{
    return &conn.id;
}
int magic_network_up(void)
{
    return conn.network_up;
}

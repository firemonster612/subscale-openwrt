/* LocalAPI ping through the data plane: disco pings via magicsock, TSMP and
 * ICMP echo through WireGuard, after Tailscale wgengine/userspace.go Ping and
 * ipnlocal's PeerForIP. Received TSMP and echo replies are dispatched here.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/engine_ping_peerapi.h"
#include "engine/engine_tsmp.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    PING_REQUESTS = 8, /* the LocalAPI connection budget; no request can grow */
    PING_EXPIRY_MS = 10000
};
struct ping_request {
    struct engine_ping_result result;
    struct netaddr ip;
    enum engine_ping_type type;
    uint8_t token[ENGINE_PING_TOKEN];
    struct node_public node;
    uint64_t started;
    void (*done)(void *, const struct engine_ping_result *);
    void *ctx;
    struct loop_timer expiry;
    struct engine_peerapi_probe probe;
};
static struct ping_request ping_requests[PING_REQUESTS];

static const char *const ping_type_names[ENGINE_PING_UNKNOWN] = {"TSMP", "disco", "ICMP",
                                                                 "peerapi"};
enum engine_ping_type engine_ping_type_parse(const char *text, size_t n)
{
    unsigned type = 0;
    while (type < ENGINE_PING_UNKNOWN &&
           (strlen(ping_type_names[type]) != n || memcmp(ping_type_names[type], text, n) != 0))
        type++;
    return (enum engine_ping_type)type;
}
const char *engine_ping_type_name(enum engine_ping_type type)
{
    return ping_type_names[type];
}

void engine_ping_cancel(void *ctx)
{
    for (size_t i = 0; i < PING_REQUESTS; i++) {
        struct ping_request *p = &ping_requests[i];
        if (!p->done || (ctx && p->ctx != ctx))
            continue;
        magic_ping_cancel(p);
        engine_peerapi_probe_cancel(&p->probe);
        loop_timer_stop(&p->expiry);
        p->done = NULL;
    }
}
static void ping_expire(struct loop_timer *timer)
{
    struct ping_request *p = container_of(timer, struct ping_request, expiry);
    engine_ping_cancel(p->ctx);
}
static void ping_done(struct ping_request *p)
{
    void (*done)(void *, const struct engine_ping_result *) = p->done;
    void *ctx = p->ctx;
    engine_ping_cancel(ctx);
    done(ctx, &p->result);
}
static void disco_reply(void *ctx, const struct magic_addr *path, uint64_t latency)
{
    struct ping_request *p = ctx;
    const struct netaddr *via = &path->ap;
    p->result.latency_us = latency;
    if (magic_is_derp(via)) {
        p->result.derp_region = via->port;
        const struct netmap *nm = engine_running_map();
        const struct nm_region *r = netmap_region(nm, via->port);
        if (r)
            fmt_copy(p->result.derp_code, sizeof p->result.derp_code, netmap_string(nm, r->code));
    } else if (path->vni)
        magic_addr_format(path, p->result.peer_relay);
    else
        netaddr_format_port(via, p->result.endpoint, sizeof p->result.endpoint);
    ping_done(p);
}
/* The request of type waiting for a reply from peer's address from with token, or NULL. */
static struct ping_request *waiting(enum engine_ping_type type, const struct node_public *peer,
                                    const struct netaddr *from, const uint8_t *token)
{
    for (size_t i = 0; i < PING_REQUESTS; i++) {
        struct ping_request *p = &ping_requests[i];
        if (p->done && p->type == type && key_node_equal(&p->node, peer) &&
            p->ip.family == from->family &&
            !memcmp(p->ip.ip, from->ip, netaddr_ip_len(from->family)) &&
            !memcmp(p->token, token, sizeof p->token))
            return p;
    }
    return NULL;
}
static void replied(struct ping_request *p)
{
    p->result.latency_us = loop_now_us() - p->started;
    ping_done(p);
}
void engine_ping_pong(const struct node_public *peer, const struct netaddr *from,
                      const uint8_t data[ENGINE_PING_TOKEN], uint16_t peerapi_port)
{
    struct ping_request *p = waiting(ENGINE_PING_TSMP, peer, from, data);
    if (!p)
        return;
    p->result.peerapi_port = peerapi_port;
    replied(p);
}
int engine_ping_echo_reply(const struct node_public *peer, const struct packet *q)
{
    const uint8_t *icmp = q->b + q->offset;
    if (q->n - q->offset < 12 || icmp[1] ||
        !((q->proto == PROTO_ICMP4 && icmp[0] == PACKET_ICMP4_ECHO_REPLY) ||
          (q->proto == PROTO_ICMP6 && icmp[0] == PACKET_ICMP6_ECHO_REPLY)))
        return 0;
    struct ping_request *p = waiting(ENGINE_PING_ICMP, peer, &q->src, icmp + 4);
    if (!p)
        return 0;
    replied(p);
    return 1;
}
/* Build in engine_ip_buffer() an ICMP echo request from src to ip carrying token. */
static size_t echo_request(const struct netaddr *ip, const uint8_t *src,
                           const uint8_t token[ENGINE_PING_TOKEN])
{
    int v4 = ip->family == AF_INET;
    uint8_t echo[12] = {v4 ? PACKET_ICMP4_ECHO_REQUEST : PACKET_ICMP6_ECHO_REQUEST};
    memcpy(echo + 4, token, ENGINE_PING_TOKEN);
    const struct engine_ip header = {
        .family = ip->family, .src = src, .dst = ip->ip, .proto = v4 ? PROTO_ICMP4 : PROTO_ICMP6};
    return engine_build_ip(&header, echo, sizeof echo);
}
/* tailcfg.Node.ComputedName: the name less the tailnet's MagicDNS suffix, else
 * the hostname, else the node key. */
static void computed_name(char *out, size_t cap, const struct netmap *nm, const struct nm_node *n)
{
    char suffix[256];
    netmap_magic_dns_suffix(nm, suffix, sizeof suffix);
    const char *name = netmap_string(nm, n->name);
    size_t len = strlen(name), slen = strlen(suffix);
    if (len && name[len - 1] == '.')
        len--;
    /* dnsname.TrimSuffix removes only whole trailing labels. */
    if (slen && len > slen + 1 && name[len - slen - 1] == '.' &&
        !memcmp(name + len - slen, suffix, slen))
        len -= slen + 1;
    const struct nm_hostinfo *hi = netmap_at(nm, n->hostinfo);
    if (len)
        fmt(out, cap, "%.*s", (int)len, name);
    else if (hi && *netmap_string(nm, hi->hostname))
        fmt_copy(out, cap, netmap_string(nm, hi->hostname));
    else
        key_node_text(out, netmap_node_key(n));
}
static void peerapi_done(struct engine_peerapi_probe *probe, const char *err)
{
    struct ping_request *p = container_of(probe, struct ping_request, probe);
    uint64_t us = loop_now_us() - p->started;
    p->result.latency_us = us ? us : 1;
    if (err) {
        fmt_copy(p->result.err, sizeof p->result.err, err);
        p->result.node_name[0] = p->result.peerapi_url[0] = 0;
    }
    ping_done(p);
}
static void peerapi_expire(struct loop_timer *timer)
{
    struct ping_request *p = container_of(timer, struct ping_request, expiry);
    peerapi_done(&p->probe, "context deadline exceeded");
}

/* LocalBackend.Ping for PingPeerAPI: the peer that owns ip exactly, then its PeerAPI base. */
static void peerapi_ping(struct ping_request *p, const struct netmap *nm, const struct netaddr *ip)
{
    fmt_copy(p->result.node_ip, sizeof p->result.node_ip, p->result.ip);
    p->started = loop_now_us();
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    const struct nm_node *peer = nm ? netmap_source_node(nm, ip) : NULL;
    struct netaddr base;
    char err[128];
    if (!peer || peer == self) {
        fmt(err, sizeof err, "no peer found with Tailscale IP %s", p->result.ip);
        peerapi_done(&p->probe, err);
        return;
    }
    if (peer->expired) {
        peerapi_done(&p->probe, "peer's node key has expired");
        return;
    }
    if (!netmap_peerapi(nm, peer, &base)) {
        fmt(err, sizeof err, "no PeerAPI base found for peer %lld (%s)", (long long)peer->id,
            p->result.ip);
        peerapi_done(&p->probe, err);
        return;
    }
    char host[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&base, host, sizeof host);
    fmt(p->result.peerapi_url, sizeof p->result.peerapi_url, "http://%s", host);
    fmt_copy(p->result.node_name, sizeof p->result.node_name, netmap_string(nm, peer->name));
    p->expiry.cb = peerapi_expire;
    loop_timer_set(&p->expiry, PING_EXPIRY_MS);
    engine_peerapi_probe(&p->probe, &base, peerapi_done);
}
static void ping_fail(struct ping_request *p, const char *err)
{
    fmt_copy(p->result.err, sizeof p->result.err, err);
    ping_done(p);
}
#ifndef UTS_OMIT_ROUTECHECK
int engine_routecheck_ping(const struct netmap *nm, const struct netaddr *ip,
                           void (*pong)(void *, const struct magic_addr *, uint64_t), void *ctx)
{
    const struct nm_node *peer = engine_peer_for_ip(nm, ip);
    if (!peer || !engine_running_map() || peer == netmap_self(nm) || peer->expired)
        return 0;
    magic_routecheck_ping(netmap_node_key(peer), pong, ctx);
    return 1;
}
#endif

/* Engine.Ping for PingDisco: the result names the peer by its first address and short name. */
static void disco_ping(struct ping_request *p, const struct netmap *nm, const struct nm_node *peer,
                       int size)
{
    if (!engine_running_map()) {
        ping_fail(p, "local tailscaled stopped");
        return;
    }
    const struct nm_prefix *a = netmap_first(nm, peer->addresses);
    if (a) {
        struct netaddr addr = prefix_addr(&a->prefix);
        netaddr_format(&addr, p->result.node_ip, sizeof p->result.node_ip);
    }
    const struct nm_hostinfo *hi = netmap_at(nm, peer->hostinfo);
    const char *name = "";
    if (peer->name.len)
        name = netmap_string(nm, peer->name);
    else if (hi)
        name = netmap_string(nm, hi->hostname);
    size_t len = peer->name.len ? strcspn(name, ".") : strlen(name);
    fmt(p->result.node_name, sizeof p->result.node_name, "%.*s", (int)len, name);
    if (peer->expired) {
        ping_fail(p, "peer's node key has expired");
        return;
    }
    magic_ping(netmap_node_key(peer), size, disco_reply, p);
}
/* Engine.Ping for PingTSMP and PingICMP: one packet through WireGuard from self's first
 * address of ip's family. */
static void ip_ping(struct ping_request *p, const struct netmap *nm, const struct nm_node *self,
                    const struct nm_node *peer)
{
    const struct netaddr *ip = &p->ip;
    const struct nm_prefix *a = self ? netmap_first(nm, self->addresses) : NULL;
    while (a && a->prefix.family != ip->family)
        a = netmap_next(nm, a);
    if (!a) {
        ping_fail(p, "no self address matching address family");
        return;
    }
    fmt_copy(p->result.node_ip, sizeof p->result.node_ip, p->result.ip);
    computed_name(p->result.node_name, sizeof p->result.node_name, nm, peer);
    random_bytes(p->token, sizeof p->token);
    size_t n = p->type == ENGINE_PING_TSMP
        ? engine_tsmp_ping(ip->family, a->prefix.ip, ip->ip, p->token)
        : echo_request(ip, a->prefix.ip, p->token);
    p->started = loop_now_us();
    engine_send_ip(netmap_node_key(peer), n);
}
void engine_ping(const struct netmap *nm, const struct netaddr *ip, enum engine_ping_type type,
                 int size, void (*done)(void *, const struct engine_ping_result *), void *ctx)
{
    struct ping_request *p = NULL;
    for (size_t i = 0; i < PING_REQUESTS && !p; i++)
        if (!ping_requests[i].done)
            p = &ping_requests[i];
    if (!p) {
        struct engine_ping_result busy = {.err = "too many pings in flight"};
        netaddr_format(ip, busy.ip, sizeof busy.ip);
        done(ctx, &busy);
        return;
    }
    memset(p, 0, sizeof *p);
    p->done = done;
    p->ctx = ctx;
    p->ip = *ip;
    p->type = type;
    netaddr_format(ip, p->result.ip, sizeof p->result.ip);
    if (type == ENGINE_PING_PEERAPI && UTS_HAS_PEERAPICLIENT) {
        peerapi_ping(p, nm, ip);
        return;
    }
    if (type == ENGINE_PING_PEERAPI) {
        fmt_copy(p->result.node_ip, sizeof p->result.node_ip, p->result.ip);
        ping_fail(p, "feature not included in this build");
        return;
    }
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    const struct nm_node *peer = engine_peer_for_ip(nm, ip);
    if (!peer) {
        ping_fail(p, "no matching peer");
        return;
    }
    if (peer == self) {
        fmt(p->result.err, sizeof p->result.err, "%s is local Tailscale IP", p->result.ip);
        p->result.local = 1;
        ping_done(p);
        return;
    }
    p->node = *netmap_node_key(peer);
    p->expiry.cb = ping_expire;
    loop_timer_set(&p->expiry, PING_EXPIRY_MS);
    if (type == ENGINE_PING_DISCO)
        disco_ping(p, nm, peer, size);
    else if (type == ENGINE_PING_TSMP || type == ENGINE_PING_ICMP)
        ip_ping(p, nm, self, peer);
    /* Any other type waits until cancellation, as the reference does. */
}

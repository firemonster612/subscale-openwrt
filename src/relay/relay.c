/* The peer relay server's lifetime, as feature/relayserver's extension runs it: the
 * RelayServerPort pref, the self node's disable-relay-server attribute and a change of
 * node start, stop and rebind it, a restart gives it new sockets, disco key and VNIs, and
 * its UDP sockets feed relay_session.c through the shared receive buffer.
 * Ported from Tailscale feature/relayserver/relayserver.go and net/udprelay/server.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "relay/relay.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include "proto/stun.h"
#include "relay/relay_internal.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

static void gc_fired(struct loop_timer *t);
/* A relayed probe carries the Geneve header outside the probed size. */
static uint8_t relay_rx[TAILCFG_MAX_PROBE_MTU - PACKET_IP4_HEADER_LEN - PACKET_UDP_HEADER_LEN +
                        GENEVE_FIXED_HEADER_SIZE];
static struct {
    struct loop_fd udp[2]; /* IPv4, IPv6; fd -1 when closed */
    struct loop_timer gc;  /* endpointGCLoop */
    uint16_t bound[2];
    uint32_t rx_drops[2]; /* the last SO_RXQ_OVFL value from each socket */
    int32_t port;         /* RelayServerPort, -1 when unset */
    uint8_t disabled;     /* the self node's disable-relay-server attribute, as last seen */
    uint8_t peer_relay;   /* Hostinfo.PeerRelay as last reported */
    char node[64];        /* Persist.NodeID of the last prefs */
} relay = {.udp = {{.fd = -1}, {.fd = -1}}, .gc = {.cb = gc_fired}, .port = -1};

int relay_send(const struct netaddr *to, const uint8_t *p, size_t n)
{
    int fd = relay.udp[to->family == AF_INET6].fd;
    if (fd < 0)
        return -1;
    union sockaddr_inet a;
    socklen_t len = netaddr_sockaddr(to, &a);
    while (sendto(fd, p, n, 0, &a.sa, len) < 0)
        if (errno != EINTR)
            return -1;
    return 0;
}
uint16_t relay_bound_port(int family)
{
    return relay.udp[family == AF_INET6].fd >= 0 ? relay.bound[family == AF_INET6] : 0;
}
static void count_overflow(const struct loop_fd *f, struct msghdr *msg)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        uint32_t count;
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SO_RXQ_OVFL ||
            c->cmsg_len < CMSG_LEN(sizeof count))
            continue;
        memcpy(&count, CMSG_DATA(c), sizeof count);
        uint32_t *last = &relay.rx_drops[f == &relay.udp[1]];
        if (count != *last) {
            metrics_relay_overflow(count - *last);
            *last = count;
        }
        return;
    }
}

static ssize_t receive(struct loop_fd *f, union sockaddr_inet *a)
{
    if (!UTS_HAS_CLIENTMETRICS) {
        socklen_t n = sizeof *a;
        return recvfrom(f->fd, relay_rx, sizeof relay_rx, MSG_TRUNC, &a->sa, &n);
    }
    _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(uint32_t))];
    // NOLINTNEXTLINE(misc-include-cleaner) -- sys/socket.h provides iovec via libc's private header.
    struct iovec iov = {.iov_base = relay_rx, .iov_len = sizeof relay_rx};
    struct msghdr msg = {.msg_name = a,
                         .msg_namelen = sizeof *a,
                         .msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control,
                         .msg_controllen = sizeof control};
    ssize_t n = recvmsg(f->fd, &msg, MSG_TRUNC);
    if (n >= 0 && !(msg.msg_flags & MSG_CTRUNC))
        count_overflow(f, &msg);
    return n;
}
/* packetReadLoop for one socket: a datagram larger than the shared buffer is dropped. */
static void ready(struct loop_fd *f, uint32_t events)
{
    (void)events;
    for (int batch = 0; batch < 64; batch++) {
        union sockaddr_inet a;
        ssize_t n = receive(f, &a);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return;
        if ((size_t)n > sizeof relay_rx)
            continue;
        struct netaddr from = netaddr_from_sockaddr(&a);
        /* A STUN binding's second byte, 0x01, can never start a Geneve header. */
        struct stun_packet stun;
        if (stun_packet_parse(&stun, relay_rx, (size_t)n) &&
            (stun.type & UINT8_MAX) == STUN_BINDING_REQUEST) {
            relay_addrs_stun(&stun);
            continue;
        }
        struct relay_datagram d = {.from = &from, .p = relay_rx, .n = (size_t)n, .now = loop_now()};
        const uint8_t *out = relay_session_input(&d);
        if (out)
            (void)relay_send(&d.to, out, d.len);
    }
}
static void gc_fired(struct loop_timer *t)
{
    relay_session_gc(loop_now());
    loop_timer_set(t, RELAY_BIND_LIFETIME_MS);
}
static void stop(void)
{
    for (int i = 0; i < 2; i++)
        if (relay.udp[i].fd >= 0) {
            loop_del(&relay.udp[i]);
            close(relay.udp[i].fd);
            relay.udp[i].fd = -1;
        }
    loop_timer_stop(&relay.gc);
    relay_addrs_stop();
    relay_session_stop();
    metrics_relay_stop();
}
static int open_family(int i, uint16_t port)
{
    int fd = sock_udp_open(i ? AF_INET6 : AF_INET, port, &relay.bound[i]);
    if (fd < 0)
        return -1;
    relay.udp[i] = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = ready};
    if (!loop_add(&relay.udp[i])) {
        static const int enable = 1;
        if (UTS_HAS_CLIENTMETRICS &&
            !setsockopt(fd, SOL_SOCKET, SO_RXQ_OVFL, &enable, sizeof enable))
            metrics_relay_overflow(0);
        relay.rx_drops[i] = 0;
        return 0;
    }
    int error = errno;
    close(fd);
    relay.udp[i].fd = -1;
    errno = error;
    return -1;
}
/* NewServer: IPv4 is required, IPv6 optional; each family binds the configured port. */
static void start(void)
{
    metrics_relay_start();
    uint16_t port = (uint16_t)relay.port;
    if (open_family(0, port)) {
        log_printf("relayserver: error initializing server: listen udp4 :%u: %s", port,
                   go_errno_text(errno));
        return;
    }
    if (open_family(1, port))
        log_printf("relayserver: ignoring IPv6 bind failure: listen udp6 :%u: %s", port,
                   go_errno_text(errno));
    log_printf("relayserver: listening on udp4:%u sockets=1", relay.bound[0]);
    if (relay.udp[1].fd >= 0)
        log_printf("relayserver: listening on udp6:%u sockets=1", relay.bound[1]);
    relay_session_start();
    relay_addrs_start();
    loop_timer_set(&relay.gc, RELAY_BIND_LIFETIME_MS);
}
static int32_t pref_port(const struct ipn_prefs *p)
{
    return p->relay_server_port.set ? p->relay_server_port.value : -1;
}
static uint8_t self_disabled(const struct netmap *map)
{
    const struct nm_node *self = netmap_self(map);
    return (uint8_t)netmap_node_has_cap(map, self, "disable-relay-server");
}
/* profileStateChanged's !sameNode. The reference passes it for a profile switch, logout,
 * reset or a login that lands on another saved profile, and not when a profile's own
 * login completes. Each of the first changes Persist.NodeID; a new profile's first login
 * only fills it in. So any change except from empty is another node. */
static int other_node(const struct ipn_prefs *prefs)
{
    int other = *relay.node && strcmp(relay.node, prefs->persist.node_id) != 0;
    fmt_copy(relay.node, sizeof relay.node, prefs->persist.node_id);
    return other;
}
/* profileStateChanged and selfNodeViewChanged: a port change, enabling, disabling or
 * another node restarts the server; static endpoints and the DERP map apply in place. */
int relay_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    int32_t port = prefs ? pref_port(prefs) : -1;
    int other = prefs && other_node(prefs);
    if (other) /* the profile reset drops the netmap: OnSelfChange with no self node */
        relay.disabled = 0;
    if (map)
        relay.disabled = self_disabled(map);
    int want = port >= 0 && !relay.disabled;
    if (relay_session_running() && (other || !want || port != relay.port))
        stop();
    relay.port = port;
    if (want && !relay_session_running())
        start();
    relay_addrs_config(map, prefs);
    uint8_t peer_relay = port >= 0;
    int changed = peer_relay != relay.peer_relay;
    relay.peer_relay = peer_relay;
    return changed;
}
void relay_hostinfo(struct json_w *w, const struct ipn_prefs *prefs)
{
    if (pref_port(prefs) < 0)
        return;
    json_key_bool(w, "PeerRelay", 1);
}
/* onAllocReq: a server that should run but failed to start is retried first. */
int relay_allocate(const struct disco_msg *req, struct disco_msg *resp)
{
    if (!relay_session_running() && relay.port >= 0 && !relay.disabled)
        start();
    if (!relay_session_running())
        return -1;
    return relay_session_allocate(req, loop_now(), resp);
}
/* serverStatus: UDPPort is the configured port, both fields null while stopped. */
void relay_status(struct json_w *w)
{
    int on = relay_session_running();
    json_obj(w);
    json_key(w, "UDPPort");
    if (on)
        json_u64(w, (uint64_t)relay.port);
    else
        json_null(w);
    json_key(w, "Sessions");
    if (on)
        relay_session_json(w);
    else
        json_null(w);
    json_obj_end(w);
}

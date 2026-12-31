/* Discover a default gateway and drive bounded PCP/PMP mappings on the loop.
 * Protocol behavior ported from Tailscale net/portmapper.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

/* The phases, whose legal steps are portmap_successors below. On the usual path
 *
 *   IDLE --start--> ROUTE --> PROBE --> PXP --> HTTP --> WAIT --timer or probe--> ROUTE
 *                     \--> RELEASE --> ROUTE
 *   any running phase --failure, network down--> WAIT
 *   any running phase --network change--> ROUTE
 *   any running phase --stop--> STOPPING --> IDLE
 *
 * ROUTE reads the route synchronously. While the last discovery is fresh it maps at once
 * (PXP, HTTP for UPnP, or WAIT without a port); otherwise it probes. When the route changed
 * under a UPnP lease, RELEASE first deletes that lease from the old route. PROBE maps with
 * NAT-PMP or PCP in PXP, else with UPnP in HTTP; PXP falls back to HTTP on timeout; HTTP
 * chains requests and every attempt ends in WAIT. STOPPING outlasts the stop call only
 * while a UPnP delete is in flight. The running phases are ROUTE to WAIT, and callbacks can
 * re-enter the mapper from any of them, so the table holds only what holds under re-entry:
 * STOPPING leads to IDLE, and nothing else does.
 *
 * Beside the phase, each independent of it for the reason given, so folding it into the phase
 * would multiply the phases:
 * - lease (struct portmap_lease), which outlives attempts. Reachable: none (0, 0); live
 *   (protocol, 1); expired (protocol, 0), which renewal replaces and stop still deletes.
 *   hold_lease and clear_lease set it whole, so a live lease without a protocol is
 *   unreachable; lease_expired only clears live.
 * - The UPnP exchange, which HTTP, RELEASE and STOPPING all run: action (which request),
 *   connected (its TCP connect finished) and permanent (AddPortMapping retried with no lease
 *   time after error 402 or 725).
 * - stop_pending: stop was called from a log callback (tracing). The phase keeps reading
 *   replies until that callback returns, so the stop runs from a zero timer. Reachable
 *   only in a running phase of the diagnostic mapper, the only one that logs.
 *   portmap_stop_state alone writes it.
 * - tracing: a log callback is on the stack, in any phase. emit in portmap_trace.c alone
 *   writes it.
 * - probe_resume_at: a probe interrupted WAIT under a live lease, so the discovery it
 *   started returns to WAIT at this deadline instead of mapping again. portmap_probe_start
 *   sets it, and the next map or completion clears it; it is read only while the lease is
 *   live. */
#define _GNU_SOURCE
#include "portmap/portmap.h"
#include "base/flag_env.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "metrics/metrics.h"
#include "portmap/portmap_internal.h"
#include "portmap/portmap_pxp.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    SERVICE_TRUST_MS = 600000,
    NEGATIVE_TRUST_MS = 5000
};
static void timeout(struct loop_timer *t);
#define RUNNING_OR_STOPPING \
    (TO(PORTMAP_ROUTE) | TO(PORTMAP_PROBE) | TO(PORTMAP_PXP) | TO(PORTMAP_HTTP) | \
     TO(PORTMAP_RELEASE) | TO(PORTMAP_WAIT) | TO(PORTMAP_STOPPING))
/* Each phase's legal successors: re-entry lets any phase but STOPPING reach every phase but
 * IDLE. */
static const uint16_t portmap_successors[] = {
    [PORTMAP_IDLE] = RUNNING_OR_STOPPING,  [PORTMAP_ROUTE] = RUNNING_OR_STOPPING,
    [PORTMAP_PROBE] = RUNNING_OR_STOPPING, [PORTMAP_PXP] = RUNNING_OR_STOPPING,
    [PORTMAP_HTTP] = RUNNING_OR_STOPPING,  [PORTMAP_RELEASE] = RUNNING_OR_STOPPING,
    [PORTMAP_WAIT] = RUNNING_OR_STOPPING,  [PORTMAP_STOPPING] = TO(PORTMAP_IDLE),
};
#undef RUNNING_OR_STOPPING

void portmap_enter(struct portmap_state *p, enum portmap_phase next)
{
    lifecycle_check(portmap_successors, p->phase, next);
    p->phase = (uint8_t)next;
}
void portmap_probe_complete(struct portmap_state *p, int error)
{
    portmap_ssdp_commit(p);
    if (p->diagnostic && p->diagnostic->probe && !p->diagnostic_probed) {
        portmap_trace_upnp(p, PORTMAP_TRACE_META);
        if (p->stop_pending)
            return;
        p->diagnostic_probed = 1;
        p->diagnostic->probe(p->diagnostic->ctx, error, p->probe);
    }
    portmap_probe_cb cb = p->probe_cb;
    p->probe_cb = NULL;
    if (cb)
        cb(error, error ? (struct portmap_probe){0} : p->probe);
}

void portmap_close_fd(struct portmap_state *p)
{
    if (p->io.fd < 0)
        return;
    loop_del(&p->io);
    close(p->io.fd);
    p->io.fd = -1;
}
static void hold_lease(struct portmap_state *p, uint32_t lifetime)
{
    p->lease.external = p->pending;
    p->lease.protocol = p->attempt;
    p->lease.live = 1;
    loop_timer_set(&p->expiry, (uint64_t)lifetime * 1000);
    p->lifetime = lifetime;
}
static void clear_lease(struct portmap_state *p)
{
    loop_timer_stop(&p->expiry);
    p->lease.protocol = 0;
    p->lease.live = 0;
    p->lease.external = (struct netaddr){0};
}
static void notify(const struct portmap_diagnostic *diagnostic, portmap_cb cb, int error,
                   const struct netaddr *external)
{
    if (diagnostic) {
        if (diagnostic->mapped)
            diagnostic->mapped(diagnostic->ctx, error, external);
    } else
        cb(error, external);
}
void portmap_withdraw(struct portmap_state *p)
{
    if (!p->lease.protocol)
        return;
    int was_live = p->lease.live;
    clear_lease(p);
    if (was_live && !p->stop_pending)
        notify(p->diagnostic, p->cb, ENETRESET, NULL);
}
static void lease_expired(struct loop_timer *t)
{
    struct portmap_state *p = container_of(t, struct portmap_state, expiry);
    p->lease.live = 0;
    if (!p->stop_pending)
        notify(p->diagnostic, p->cb, ENETRESET, NULL);
}
void portmap_complete(struct portmap_state *p, int error, uint32_t lifetime)
{
    portmap_close_fd(p);
    loop_timer_stop(&p->timer);
    if (p->phase == PORTMAP_STOPPING) {
        portmap_cb cb = p->cb;
        const struct portmap_diagnostic *diagnostic = p->diagnostic;
        p->cb = NULL;
        portmap_enter(p, PORTMAP_IDLE);
        clear_lease(p);
        portmap_probe_complete(p, ECANCELED);
        notify(diagnostic, cb, ECANCELED, NULL);
        return;
    }
    if (error == ENETUNREACH) {
        clear_lease(p);
        p->pmp_seen_at = p->pcp_seen_at = p->upnp_seen_at = p->discovered = 0;
    }
    portmap_enter(p, PORTMAP_WAIT);
    uint64_t now = loop_now(), delay = PORTMAP_RETRY_MS;
    uint64_t resume_at = p->probe_resume_at;
    p->probe_resume_at = 0;
    if (p->lease.live && resume_at) {
        loop_timer_set(&p->timer, resume_at > now ? resume_at - now : 0);
        portmap_probe_complete(p, error);
        return;
    }
    if (!error && lifetime) {
        hold_lease(p, lifetime);
        delay = (uint64_t)lifetime * 500;
        portmap_trace_mapping(p);
    } else if (error && p->lease.live && now < p->expiry.when) {
        /* A failed renewal must not withdraw a still-live endpoint. */
        delay = p->expiry.when - now;
        if (delay > PORTMAP_RETRY_MS)
            delay = PORTMAP_RETRY_MS;
    }
    if (p->stop_pending) {
        loop_timer_set(&p->timer, 0);
        return;
    }
    if (p->local_port)
        loop_timer_set(&p->timer, delay);
    portmap_probe_complete(p, error);
    if (!portmap_running(p) || p->stop_pending)
        return;
    if (error && p->lease.live)
        return;
    notify(p->diagnostic, p->cb, error, error || !p->local_port ? NULL : &p->lease.external);
}
/* A PCP or NAT-PMP request for the mapping this attempt holds. Lifetime 0 deletes it
 * (RFC 6886 3.4, RFC 6887 15). */
static int map_request(struct portmap_state *p, uint32_t lifetime)
{
    int deleting = !lifetime;
    if (p->attempt == PORTMAP_PCP) {
        uint8_t pkt[PORTMAP_PCP_MAP_LEN];
        struct portmap_pcp_map map = {
            .nonce = p->nonce,
            .local_port = p->local_port,
            .external_port = deleting ? 0 : p->lease.external.port,
            .lifetime = lifetime,
            .suggest_ipv4 = !deleting || p->lease.external.family == AF_INET,
        };
        memcpy(map.self, p->self.ip, 4);
        portmap_pcp_map_request(pkt, &map);
        return portmap_send_udp(p, PORTMAP_PXP_PORT, pkt, sizeof pkt, NULL);
    }
    uint8_t pkt[PORTMAP_PMP_MAP_REQUEST_LEN];
    portmap_pmp_map_request(pkt, p->local_port, p->lease.external.port, lifetime);
    return portmap_send_udp(p, PORTMAP_PXP_PORT, pkt, sizeof pkt, NULL);
}
/* Ask the gateway to delete the NAT-PMP or PCP mapping, best effort: no reply is awaited. */
static void delete_pxp(struct portmap_state *p)
{
    p->attempt = p->lease.protocol;
    if (!portmap_udp_open(p))
        (void)map_request(p, 0);
}
void portmap_map(struct portmap_state *p)
{
    if (p->probe_resume_at && p->lease.live) {
        portmap_complete(p, 0, 0);
        return;
    }
    p->probe_resume_at = 0;
    portmap_probe_complete(p, 0);
    if (!portmap_running(p) || p->stop_pending)
        return;
    p->pending = (struct netaddr){0};
    p->lifetime = 0;
    p->attempt_deadline = loop_now() + PORTMAP_ATTEMPT_MS;
    if (!p->local_port) {
        portmap_complete(p, 0, 0);
        return;
    }
    if (!p->pmp_ip.family && !p->pcp_seen) {
        portmap_upnp(p);
        return;
    }
    p->attempt = p->pmp_ip.family ? PORTMAP_PMP : PORTMAP_PCP;
    portmap_enter(p, PORTMAP_PXP);
    if (p->attempt == PORTMAP_PCP && p->lease.protocol != PORTMAP_PCP)
        random_bytes(p->nonce, sizeof p->nonce);
    if (portmap_udp_open(p)) {
        portmap_complete(p, errno, 0);
        return;
    }
    /* NAT-PMP's public address came with its probe reply; the map reply brings the port. */
    if (p->attempt == PORTMAP_PMP)
        p->pending = p->pmp_ip;
    loop_timer_set(&p->timer, PORTMAP_RECEIVE_MS);
    if (map_request(p, PORTMAP_LEASE_SECONDS))
        portmap_complete(p, errno, 0);
}
/* A service's probe result, trusted for SERVICE_TRUST_MS from its own last response. */
static unsigned trusted(uint64_t now, uint64_t seen_at)
{
    return seen_at && now - seen_at < SERVICE_TRUST_MS;
}
static void probe(struct portmap_state *p)
{
#define SEARCH(target) \
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: " target \
    "\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n"
    static const char all[] = SEARCH("ssdp:all"),
                      igd[] = SEARCH("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
#undef SEARCH
    static const uint8_t multicast[4] = {239, 255, 255, 250}, pmp[PORTMAP_PMP_ADDRESS_REQUEST_LEN];
    uint8_t pcp[PORTMAP_PCP_HEADER_LEN];
    portmap_pcp_announce(pcp, p->self.ip);
    portmap_enter(p, PORTMAP_PROBE);
    uint64_t now = loop_now();
    /* Each service ages from its own response, never from another probe. */
    unsigned found = (trusted(now, p->upnp_seen_at) ? PORTMAP_UPNP : 0) |
        (trusted(now, p->pmp_seen_at) && p->pmp_ip.family ? PORTMAP_PMP : 0) |
        (trusted(now, p->pcp_seen_at) ? PORTMAP_PCP : 0);
    p->probe = (struct portmap_probe){found};
    p->pcp_seen = (found & PORTMAP_PCP) != 0;
    p->first_reply = 0;
    if (!(found & PORTMAP_UPNP))
        p->nmeta = 0;
    if (!(found & PORTMAP_PMP))
        p->pmp_ip.family = 0;
    /* Probe each enabled protocol whose last answer is no longer trusted. */
    unsigned ask = portmap_protocols(p) & ~found;
    if (ask & PORTMAP_PMP)
        metric_inc(PORTMAP_PMP_SENT);
    if (ask & PORTMAP_PCP)
        metric_inc(PORTMAP_PCP_SENT);
    if (ask & PORTMAP_UPNP)
        metric_inc(PORTMAP_UPNP_SENT);
    if (((ask & PORTMAP_PMP) && portmap_send_udp(p, PORTMAP_PXP_PORT, pmp, sizeof pmp, NULL) &&
         !p->diagnostic) ||
        ((ask & PORTMAP_PCP) && portmap_send_udp(p, PORTMAP_PXP_PORT, pcp, sizeof pcp, NULL) &&
         !p->diagnostic) ||
        ((ask & PORTMAP_UPNP) &&
         portmap_send_udp(p, PORTMAP_SSDP_PORT, all, sizeof all - 1, NULL) && !p->diagnostic)) {
        portmap_complete(p, errno, 0);
        return;
    }
    /* Multicast can be unavailable even when unicast discovery works. */
    if (ask & PORTMAP_UPNP) {
        (void)portmap_send_udp(p, PORTMAP_SSDP_PORT, all, sizeof all - 1, multicast);
        (void)portmap_send_udp(p, PORTMAP_SSDP_PORT, igd, sizeof igd - 1, multicast);
    }
    loop_timer_set(&p->timer, PORTMAP_RECEIVE_MS);
}
/* Finish the read-only route query, releasing a lease on its original LAN
 * before replacing its gateway/source. SOAP deletion remains asynchronous. */
void portmap_route_ready(struct portmap_state *p)
{
    bool released = p->phase == PORTMAP_RELEASE;
    if (released)
        portmap_enter(p, PORTMAP_ROUTE);
    int changed = released || portmap_route_changed(p);
    if (p->lease.protocol && changed) {
        if (!released && p->lease.protocol == PORTMAP_UPNP) {
            portmap_enter(p, PORTMAP_RELEASE);
            portmap_upnp_delete(p);
            portmap_withdraw(p);
            return;
        }
        if (!released)
            delete_pxp(p);
        portmap_withdraw(p);
        if (!portmap_running(p))
            return;
    }
    if (changed) {
        p->upnp.device.n = 0;
        p->pmp_seen_at = p->pcp_seen_at = p->upnp_seen_at = p->discovered = 0;
        p->probe = (struct portmap_probe){0};
        p->pmp_ip.family = p->pcp_seen = p->nmeta = p->previous_nmeta = 0;
    }
    p->gateway = p->route_gateway;
    p->self = p->route_self;
    if (p->diagnostic && p->diagnostic->ready)
        p->diagnostic->ready(p->diagnostic->ctx, &p->gateway, &p->self);
    if (p->diagnostic && flag_env_bool("TS_DISABLE_PORTMAPPER")) {
        portmap_complete(p, ENOTSUP, 0);
        return;
    }
    if (portmap_udp_open(p)) {
        portmap_complete(p, errno, 0);
        return;
    }
    /* Negative probes are reusable for five seconds; services age separately. */
    if (!p->probe_cb && !changed && p->discovered && loop_now() - p->discovered < NEGATIVE_TRUST_MS)
        portmap_map(p);
    else
        probe(p);
}
void portmap_discover(struct portmap_state *p)
{
    portmap_close_fd(p);
    portmap_enter(p, PORTMAP_ROUTE);
    int error = portmap_route_lookup(p);
    if (error)
        portmap_complete(p, error, 0);
    else
        portmap_route_ready(p);
}
static void timeout(struct loop_timer *t)
{
    struct portmap_state *p = container_of(t, struct portmap_state, timer);
    if (p->stop_pending) {
        portmap_stop_state(p);
        return;
    }
    switch (p->phase) {
    case PORTMAP_PROBE:
        p->discovered = loop_now();
        portmap_map(p);
        break;
    case PORTMAP_PXP:
        portmap_upnp(p);
        break;
    case PORTMAP_HTTP:
    case PORTMAP_RELEASE:
    case PORTMAP_STOPPING:
        portmap_upnp_fail(p);
        break;
    case PORTMAP_WAIT:
        portmap_discover(p);
        break;
    default:
        portmap_complete(p, ETIMEDOUT, 0);
        break;
    }
}
int portmap_start_state(struct portmap_state *p, uint16_t local_port, portmap_cb cb,
                        const struct portmap_diagnostic *diagnostic)
{
    if (p->phase != PORTMAP_IDLE) {
        errno = EBUSY;
        return -1;
    }
    if (!cb && !diagnostic) {
        errno = EINVAL;
        return -1;
    }
    /* Do not touch the BSS scratch until network input actually needs it. */
    memset(p, 0, offsetof(struct portmap_state, upnp));
    p->upnp.device.n = 0;
    p->io.fd = -1;
    p->cb = cb;
    p->diagnostic = diagnostic;
    p->local_port = local_port;
    p->timer.cb = timeout;
    p->expiry.cb = lease_expired;
    portmap_discover(p);
    return 0;
}
void portmap_stop_state(struct portmap_state *p)
{
    if (!portmap_running(p))
        return;
    if (p->tracing) {
        p->stop_pending = 1;
        loop_timer_set(&p->timer, 0);
        return;
    }
    p->stop_pending = 0;
    portmap_enter(p, PORTMAP_STOPPING);
    portmap_trace_stop(p);
    loop_timer_stop(&p->timer);
    loop_timer_stop(&p->expiry);
    portmap_close_fd(p);
    if (p->lease.protocol == PORTMAP_UPNP) {
        portmap_upnp_delete(p);
        return;
    }
    if (p->lease.protocol)
        delete_pxp(p);
    portmap_complete(p, 0, 0);
}

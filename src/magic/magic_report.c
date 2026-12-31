/* What a netcheck round publishes: our candidate endpoints (determineEndpoints, with
 * the endpoint tracker and netmon.LocalAddresses) and NetInfo (updateNetInfo).
 * After Tailscale wgengine/magicsock and net/netmon.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/opt_bool.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "metrics/metrics.h"
#include "portmap/portmap.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct {
    struct tailcfg_endpoint cached[TAILCFG_MAX_ENDPOINTS], eps[TAILCFG_MAX_ENDPOINTS];
    uint64_t cached_until[TAILCFG_MAX_ENDPOINTS];
    size_t neps;
    uint64_t eps_at; /* when endpoints were last determined, ms */
    char basic[256]; /* NetInfo without latencies, for BasicallyEqual */
} rep;
static const struct magic_cb *upcalls; /* apart from rep, which reset wipes */
static struct netaddr static_endpoints[TAILCFG_MAX_ENDPOINTS];
static size_t nstatic;

static void add_endpoint(struct tailcfg_endpoint *eps, size_t *n, const struct netaddr *a,
                         uint8_t type)
{
    if (!a->family || *n == TAILCFG_MAX_ENDPOINTS)
        return;
    for (size_t i = 0; i < *n; i++)
        if (netaddr_equal(&eps[i].addr, a))
            return;
    eps[*n].addr = *a;
    eps[(*n)++].type = type;
}
/* GetGlobalAddrs: after a family's first STUN mapping, every other one seen twice, for
 * NATs that map new STUN sessions anew while the first mapping takes no new traffic. */
static void add_repeated(struct tailcfg_endpoint *eps, size_t *n, const struct netcheck_result *r,
                         int family)
{
    for (size_t i = 0; i < r->nprobes; i++) {
        const struct netaddr *a = &r->probes[i].mapped;
        unsigned seen = 0;
        for (size_t j = 0; a->family == family && j < r->nprobes; j++)
            seen += netaddr_equal(&r->probes[j].mapped, a);
        if (seen > 1)
            add_endpoint(eps, n, a, TAILCFG_ENDPOINT_STUN);
    }
}
/* endpointTracker keeps external candidates for 5m10s through temporary
 * changes. Go bounds each IP to six ports; our advertised set also caps the
 * whole cache at TAILCFG_MAX_ENDPOINTS. Local addresses never enter it. */
static void cached_endpoints(struct tailcfg_endpoint *eps, size_t *n)
{
    uint64_t now = loop_now();
    for (size_t i = 0; i < *n; i++) {
        size_t slot = TAILCFG_MAX_ENDPOINTS, oldest = 0, per_ip = 0;
        uint64_t oldest_at = UINT64_MAX;
        for (size_t j = 0; j < TAILCFG_MAX_ENDPOINTS; j++) {
            if (rep.cached_until[j] < now) {
                if (slot == TAILCFG_MAX_ENDPOINTS)
                    slot = j;
                continue;
            }
            const struct tailcfg_endpoint *c = &rep.cached[j];
            if (c->type == eps[i].type && netaddr_equal(&c->addr, &eps[i].addr)) {
                slot = j;
                per_ip = 0;
                break;
            }
            if (c->addr.family == eps[i].addr.family && !memcmp(c->addr.ip, eps[i].addr.ip, 16)) {
                per_ip++;
                if (rep.cached_until[j] < oldest_at) {
                    oldest_at = rep.cached_until[j];
                    oldest = j;
                }
            }
        }
        if (per_ip >= 6)
            slot = oldest;
        if (slot == TAILCFG_MAX_ENDPOINTS)
            continue;
        rep.cached[slot] = eps[i];
        rep.cached_until[slot] = now + 310000;
    }
    for (size_t j = 0; j < TAILCFG_MAX_ENDPOINTS; j++)
        if (rep.cached_until[j] >= now)
            add_endpoint(eps, n, &rep.cached[j].addr, rep.cached[j].type);
}
/* determineEndpoints: port mapping and STUN first, then static and local addresses. */
static size_t determine_endpoints(struct tailcfg_endpoint *eps, const struct netcheck_result *r,
                                  struct netaddr *local, size_t nl)
{
    size_t n = 0;
    memset(eps, 0, TAILCFG_MAX_ENDPOINTS * sizeof *eps);
    if (!MAGIC_UDP_ENABLED)
        return 0;
    add_endpoint(eps, &n, &r->portmapped, TAILCFG_ENDPOINT_PORTMAPPED);
    add_endpoint(eps, &n, &r->global[NETADDR_V4], TAILCFG_ENDPOINT_STUN);
    add_repeated(eps, &n, r, AF_INET);
    add_endpoint(eps, &n, &r->global[NETADDR_V6], TAILCFG_ENDPOINT_STUN);
    add_repeated(eps, &n, r, AF_INET6);
    uint16_t fixed = magic_socket_fixed_port();
    if (r->varies == OPT_TRUE && fixed) {
        struct netaddr a = r->global[NETADDR_V4];
        a.port = fixed;
        add_endpoint(eps, &n, &a, TAILCFG_ENDPOINT_STUN4_LOCAL_PORT);
    }
    size_t fresh = n;
    cached_endpoints(eps, &n);
    size_t cached = n;
    for (size_t i = 0; i < nstatic; i++)
        add_endpoint(eps, &n, &static_endpoints[i], TAILCFG_ENDPOINT_EXPLICIT_CONF);
    for (size_t i = 0; i < nl; i++) {
        local[i].port = magic_socket_port(netaddr_slot(local[i].family));
        /* endpointTracker adds cached candidates without adding them to
         * determineEndpoints' seen set. A local address may therefore also
         * appear as a cached external candidate after a WAN flap. */
        bool seen = false;
        for (size_t j = 0; j < n; j++)
            if ((j < fresh || j >= cached) && netaddr_equal(&eps[j].addr, &local[i]))
                seen = true;
        if (!seen && n < TAILCFG_MAX_ENDPOINTS) {
            eps[n].addr = local[i];
            eps[n++].type = TAILCFG_ENDPOINT_LOCAL;
        }
    }
    return n;
}

static void json_opt_bool(struct json_w *w, const char *key, int value)
{
    json_key(w, key);
    json_bool(w, value);
}
/* NetInfo as tailcfg marshals it: fields in struct order, latency map keys
 * sorted as strings, seconds as decimals. basic gets the same without
 * DERPLatency, to tell a real change from new latencies. */
static void report_netinfo(const struct netcheck_result *r)
{
    static char text[TAILCFG_NETINFO_JSON_MAX];
    struct {
        char key[12];
        uint32_t us;
    } lat[NETCHECK_REGIONS * NETADDR_SLOTS];
    size_t nlat = 0;
    int udp = 0, v6 = 0;
    for (size_t i = 0; i < r->nprobes; i++) {
        const struct netcheck_probe *pr = &r->probes[i];
        if (!pr->latency_us)
            continue;
        udp = 1;
        v6 |= pr->to.family == AF_INET6;
        char key[12];
        fmt(key, sizeof key, "%u-v%c", pr->region, pr->to.family == AF_INET6 ? '6' : '4');
        size_t j = 0;
        while (j < nlat && strcmp(lat[j].key, key) != 0)
            j++;
        if (j < nlat) { /* the region and family's fastest probe */
            lat[j].us = pr->latency_us < lat[j].us ? pr->latency_us : lat[j].us;
            continue;
        }
        if (nlat == sizeof lat / sizeof lat[0])
            continue;
        j = nlat++;
        while (j && strcmp(lat[j - 1].key, key) > 0) {
            lat[j] = lat[j - 1];
            j--;
        }
        memcpy(lat[j].key, key, sizeof key);
        lat[j].us = pr->latency_us;
    }
    struct json_w w;
    json_w_init(&w, text, sizeof text - 1);
    json_obj(&w);
    if (r->varies != OPT_UNSET)
        json_opt_bool(&w, "MappingVariesByDestIP", r->varies == OPT_TRUE);
    json_opt_bool(&w, "WorkingIPv6", v6);
    json_opt_bool(&w, "OSHasIPv6", magic_socket_fd(NETADDR_V6) >= 0);
    json_opt_bool(&w, "WorkingUDP", udp);
    json_opt_bool(&w, "WorkingICMPv4", 0);
    if (r->portmapped.family)
        json_opt_bool(&w, "HavePortMap", 1);
    if (r->portmap) {
        json_opt_bool(&w, "UPnP", (r->portmap->protocols & PORTMAP_UPNP) != 0);
        json_opt_bool(&w, "PMP", (r->portmap->protocols & PORTMAP_PMP) != 0);
        json_opt_bool(&w, "PCP", (r->portmap->protocols & PORTMAP_PCP) != 0);
    }
    if (r->home)
        json_key_u64(&w, "PreferredDERP", r->home);
    size_t basic_len = w.len;
    if (nlat) {
        json_key(&w, "DERPLatency");
        json_obj(&w);
        for (size_t i = 0; i < nlat; i++) {
            char seconds[24];
            size_t n =
                fmt(seconds, sizeof seconds, "%u.%06u", lat[i].us / 1000000, lat[i].us % 1000000);
            while (seconds[n - 1] == '0')
                n--;
            if (seconds[n - 1] == '.')
                n--;
            json_key(&w, lat[i].key);
            json_raw(&w, seconds, n);
        }
        json_obj_end(&w);
    }
    json_obj_end(&w);
    if (w.overflow)
        return;
    text[w.len] = 0;
    if (basic_len < sizeof rep.basic &&
        (strlen(rep.basic) != basic_len || memcmp(rep.basic, text, basic_len) != 0)) {
        memcpy(rep.basic, text, basic_len);
        rep.basic[basic_len] = 0;
        upcalls->netinfo(text);
    }
}

static int has_endpoint(const struct tailcfg_endpoint *eps, size_t n,
                        const struct tailcfg_endpoint *e)
{
    for (size_t i = 0; i < n; i++)
        if (eps[i].type == e->type && netaddr_equal(&eps[i].addr, &e->addr))
            return 1;
    return 0;
}
/* endpointSetsEqual: the same endpoints in any order. */
static int endpoint_sets_equal(const struct tailcfg_endpoint *a, size_t na,
                               const struct tailcfg_endpoint *b, size_t nb)
{
    for (size_t i = 0; i < na; i++)
        if (!has_endpoint(b, nb, &a[i]))
            return 0;
    for (size_t i = 0; i < nb; i++)
        if (!has_endpoint(a, na, &b[i]))
            return 0;
    return 1;
}
void magic_report(const struct netcheck_result *r)
{
    metric_inc(ENDPOINTS);
    report_netinfo(r);
    struct tailcfg_endpoint eps[TAILCFG_MAX_ENDPOINTS];
    struct netaddr local[NETLINK_LOCAL_MAX];
    size_t nl = 0;
    if (MAGIC_UDP_ENABLED && netlink_local_addresses(local, NETLINK_LOCAL_MAX, &nl))
        return;
    size_t n = determine_endpoints(eps, r, local, nl);
    rep.eps_at = loop_now();
    if (!endpoint_sets_equal(eps, n, rep.eps, rep.neps)) {
        memcpy(rep.eps, eps, sizeof eps);
        rep.neps = n;
        upcalls->endpoints(rep.eps, n);
    }
}
void magic_report_init(const struct magic_cb *cb)
{
    upcalls = cb;
    nstatic = 0;
}
void magic_report_reset(void)
{
    memset(&rep, 0, sizeof rep);
}
const struct tailcfg_endpoint *magic_endpoints(size_t *n)
{
    *n = rep.neps;
    return rep.eps;
}
void magic_set_static_endpoints(const struct netaddr *endpoints, size_t n)
{
    if (!MAGIC_UDP_ENABLED)
        return;
    size_t i = 0;
    while (i < n && i < nstatic && netaddr_equal(&endpoints[i], &static_endpoints[i]))
        i++;
    if (i == n && i == nstatic)
        return;
    memcpy(static_endpoints, endpoints, n * sizeof *endpoints);
    nstatic = n;
    magic_restun("static-endpoint-change");
}
int magic_endpoints_fresh(void)
{
    return rep.eps_at && loop_now() - rep.eps_at < MAGIC_ENDPOINTS_FRESH_ENOUGH_MS;
}

int magic_report_has_netinfo(void)
{
    return rep.basic[0] != 0;
}

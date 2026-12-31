/* Print netcheck's report of one check, as text or netcheck.Report's JSON.
 * After cmd/tailscale/cli/netcheck.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_netcheck_report.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_out.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include "portmap/portmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* An opt.Bool's text: "true", "false", or "" when unset. */
static const char *opt_bool(unsigned value)
{
    if (value == OPT_UNSET)
        return "";
    return value == OPT_TRUE ? "true" : "false";
}
static const char *bool_text(int value)
{
    return value ? "true" : "false";
}
/* A found port-mapping protocol as an opt.Bool. */
static unsigned opt_found(unsigned found)
{
    return found ? OPT_TRUE : OPT_FALSE;
}
static void optional(struct json_w *w, const char *name, unsigned value)
{
    const char *text = value != OPT_UNSET ? opt_bool(value) : "null";
    json_key(w, name);
    json_raw(w, text, strlen(text));
}
static void boolean(struct json_w *w, const char *name, int value)
{
    json_key(w, name);
    json_bool(w, value);
}
static const struct nm_region *regions(const struct netmap *map)
{
    const struct nm_derp *d = netmap_at(map, netmap_state(map)->derp);
    return d ? netmap_first(map, d->regions) : NULL;
}
static void latency_json(struct json_w *w, const struct netmap *map,
                         const struct netcheck_result *r, int family)
{
    json_obj(w);
    for (const struct nm_region *g = regions(map); g; g = netmap_next(map, g)) {
        uint32_t us = magic_netcheck_latency(r, g->region_id, family);
        if (!us)
            continue;
        char key[24];
        fmt(key, sizeof key, "%lld", (long long)g->region_id);
        json_key(w, key);
        json_u64(w, (uint64_t)us * 1000);
    }
    json_obj_end(w);
}
static void addresses_json(struct json_w *w, const struct netcheck_result *r, int family)
{
    if (!r->global[netaddr_slot(family)].family) {
        json_null(w);
        return;
    }
    json_obj(w);
    for (size_t i = 0; i < r->nprobes; i++) {
        const struct netaddr *a = &r->probes[i].mapped;
        if (a->family != family)
            continue;
        size_t count = 1;
        int seen = 0;
        for (size_t j = 0; j < i; j++)
            seen |= netaddr_equal(a, &r->probes[j].mapped);
        if (seen)
            continue;
        for (size_t j = i + 1; j < r->nprobes; j++)
            count += netaddr_equal(a, &r->probes[j].mapped);
        char text[64];
        netaddr_format_port(a, text, sizeof text);
        json_key(w, text);
        json_u64(w, count);
    }
    json_obj_end(w);
}
static int report_json(const struct cli_netcheck_report *rep, const struct netcheck_result *r,
                       const char *now)
{
    struct json_w w;
    json_w_init(&w, rep->json, rep->json_cap);
    json_obj(&w);
    json_key_str(&w, "Now", now);
    int sent[2] = {r->can_send & 1, r->can_send & 2};
    for (size_t i = 0; i < r->nprobes; i++)
        sent[r->probes[i].to.family == AF_INET6] |= r->probes[i].sent;
    boolean(&w, "UDP", r->global[0].family || r->global[1].family);
    boolean(&w, "IPv6", r->global[1].family || (r->reachable & 2));
    boolean(&w, "IPv4", r->global[0].family || (r->reachable & 1));
    boolean(&w, "IPv6CanSend", sent[1]);
    boolean(&w, "IPv4CanSend", sent[0]);
    boolean(&w, "OSHasIPv6", rep->os_has_ipv6);
    boolean(&w, "ICMPv4", r->icmp_v4);
    optional(&w, "MappingVariesByDestIP", r->varies);
    unsigned found = r->portmap ? r->portmap->protocols : 0;
    optional(&w, "UPnP", r->portmap ? opt_found(found & PORTMAP_UPNP) : OPT_UNSET);
    optional(&w, "PMP", r->portmap ? opt_found(found & PORTMAP_PMP) : OPT_UNSET);
    optional(&w, "PCP", r->portmap ? opt_found(found & PORTMAP_PCP) : OPT_UNSET);
    json_key_u64(&w, "PreferredDERP", r->home);
    json_key(&w, "RegionLatency");
    latency_json(&w, rep->map, r, 0);
    json_key(&w, "RegionV4Latency");
    latency_json(&w, rep->map, r, AF_INET);
    json_key(&w, "RegionV6Latency");
    latency_json(&w, rep->map, r, AF_INET6);
    json_key(&w, "GlobalV4Counters");
    addresses_json(&w, r, AF_INET);
    json_key(&w, "GlobalV6Counters");
    addresses_json(&w, r, AF_INET6);
    for (int i = 0; i < 2; i++) {
        char text[64] = "";
        if (r->global[i].family)
            netaddr_format_port(r->global + i, text, sizeof text);
        json_key_str(&w, i ? "GlobalV6" : "GlobalV4", text);
    }
    optional(&w, "CaptivePortal", r->captive);
    json_obj_end(&w);
    if (w.overflow)
        return cli_fail("netcheck: report too large");
    if (rep->format == CLI_NETCHECK_JSON_INDENTED) {
        if (cli_out_json_in(rep->pretty, rep->pretty_cap, rep->json, w.len, "\t", ""))
            return cli_fail("netcheck: report too large");
    } else
        cli_out(rep->json, w.len);
    cli_out(LIT("\n"));
    return 0;
}

/* The report's PortMapping line: the protocols the probe found. */
static void port_mapping_text(char *out, size_t cap, const struct netcheck_result *r)
{
    if (!UTS_HAS_PORTMAPPER)
        fmt(out, cap, "binary built without portmapper support");
    else if (!r->portmap)
        fmt(out, cap, "not checked");
    else {
        unsigned found = r->portmap->protocols;
        fmt(out, cap, "%s%s%s%s%s", found & PORTMAP_UPNP ? "UPnP" : "",
            (found & PORTMAP_UPNP) && (found & PORTMAP_PMP) ? ", " : "",
            found & PORTMAP_PMP ? "NAT-PMP" : "",
            (found & (PORTMAP_UPNP | PORTMAP_PMP)) && (found & PORTMAP_PCP) ? ", " : "",
            found & PORTMAP_PCP ? "PCP" : "");
    }
}
/* A region's latency for ordering: no answer sorts last. */
static uint32_t rank_latency(const struct netcheck_result *r, const struct nm_region *g)
{
    uint32_t us = magic_netcheck_latency(r, g->region_id, 0);
    return us ? us : UINT32_MAX;
}
/* The region after `after` (NULL: the first) by latency, then region ID, as the reference
 * sorts the DERP latency lines; NULL after the last. */
static const struct nm_region *next_by_latency(const struct netmap *map,
                                               const struct netcheck_result *r,
                                               const struct nm_region *after)
{
    uint32_t floor = after ? rank_latency(r, after) : 0;
    int64_t floor_id = after ? after->region_id : 0;
    const struct nm_region *best = NULL;
    uint32_t best_lat = 0;
    for (const struct nm_region *g = regions(map); g; g = netmap_next(map, g)) {
        uint32_t lat = rank_latency(r, g);
        if (lat < floor || (lat == floor && g->region_id <= floor_id))
            continue;
        if (!best || lat < best_lat || (lat == best_lat && g->region_id < best->region_id)) {
            best = g;
            best_lat = lat;
        }
    }
    return best;
}
static void print_latencies(const struct cli_netcheck_report *rep, const struct netcheck_result *r)
{
    const struct netmap *map = rep->map;
    for (const struct nm_region *g = next_by_latency(map, r, NULL); g;
         g = next_by_latency(map, r, g)) {
        uint32_t lat = rank_latency(r, g);
        char duration[FMT_DURATION_MAX] = "", num[32] = "";
        if (lat != UINT32_MAX) /* microseconds, rounded to a tenth of a millisecond */
            fmt_duration(duration, sizeof duration, (int64_t)((lat + 50) / 100) * 100000);
        if (rep->verbose)
            fmt(num, sizeof num, "derp%lld, ", (long long)g->region_id);
        fd_printf_stdout("\t\t- %3s: %-7s (%s%s)\n", netmap_string(map, g->code), duration, num,
                         netmap_string(map, g->name));
    }
}
static void report_text(const struct cli_netcheck_report *rep, const struct netcheck_result *r,
                        const char *now)
{
    enum {
        DATE_TEXT = sizeof "2006-01-02" - 1 /* RFC 3339's date, before its T */
    };
    fd_printf_stdout("\nReport:\n\t* Time: %.*s %s\n\t* UDP: %s\n", (int)DATE_TEXT, now,
                     now + DATE_TEXT + 1,
                     r->global[0].family || r->global[1].family ? "true" : "false");
    for (int i = 0; i < 2; i++) {
        char text[64];
        netaddr_format_port(r->global + i, text, sizeof text);
        const char *no_address = "(no addr found)";
        if (i && !(r->reachable & 2))
            no_address = rep->os_has_ipv6 ? "no, but OS has support" : "no, unavailable in OS";
        fd_printf_stdout("\t* IPv%c: %s%s\n", i ? '6' : '4',
                         r->global[i].family ? "yes, " : no_address,
                         r->global[i].family ? text : "");
    }
    char mapping[40];
    port_mapping_text(mapping, sizeof mapping, r);
    fd_printf_stdout("\t* MappingVariesByDestIP: %s\n\t* PortMapping: %s\n", opt_bool(r->varies),
                     mapping);
    if (r->captive)
        fd_printf_stdout("\t* CaptivePortal: %s\n", opt_bool(r->captive));
    const struct nm_region *home = NULL;
    for (const struct nm_region *g = regions(rep->map); g; g = netmap_next(rep->map, g))
        if (g->region_id == r->home)
            home = g;
    if (!home || !magic_netcheck_latency(r, home->region_id, 0)) {
        fd_printf_stdout("\t* Nearest DERP: unknown (no response to latency probes)\n");
        return;
    }
    fd_printf_stdout("\t* Nearest DERP: %s\n\t* DERP latency:\n",
                     netmap_string(rep->map, home->name));
    print_latencies(rep, r);
}

int cli_netcheck_print(const struct cli_netcheck_report *rep, const struct netcheck_result *r,
                       const char *now)
{
    if (rep->format != CLI_NETCHECK_TEXT)
        return report_json(rep, r, now);
    report_text(rep, r, now);
    return 0;
}

static void log_distances(const struct netcheck_result *r)
{
    unsigned previous = 0;
    int comma = 0;
    for (;;) {
        unsigned next = UINT16_MAX + 1u;
        for (size_t i = 0; i < r->nprobes; i++) {
            unsigned id = r->probes[i].region;
            if (r->probes[i].mapped.family && id > previous && id < next)
                next = id;
        }
        if (next > UINT16_MAX)
            return;
        for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
            uint32_t us = magic_netcheck_latency(r, next, netaddr_slot_family(slot));
            if (!us)
                continue;
            char duration[FMT_DURATION_MAX];
            fmt_duration(duration, sizeof duration, ((int64_t)us + 500) / 1000 * 1000000);
            fd_printf(2, "%s%uv%u:%s", comma ? "," : "", next, slot == NETADDR_V4 ? 4u : 6u,
                      duration);
            comma = 1;
        }
        previous = next;
    }
}

void cli_netcheck_log_report(const struct cli_netcheck_report *rep, const struct netcheck_result *r)
{
    int v4 = r->global[0].family || (r->reachable & 1);
    int v6 = r->global[1].family || (r->reachable & 2);
    int udp = r->global[0].family || r->global[1].family;
    cli_log_time();
    fd_printf(2, "netcheck: [v1] report: udp=%s%s", bool_text(udp), v4 ? "" : " v4=false");
    if (!udp)
        fd_printf(2, " icmpv4=%s", bool_text(r->icmp_v4));
    fd_printf(2, " v6=%s", bool_text(v6));
    if (!v6)
        fd_printf(2, " v6os=%s", bool_text(rep->os_has_ipv6));
    unsigned protocols = r->portmap ? r->portmap->protocols : 0;
    fd_printf(2, " mapvarydest=%s portmap=%s%s%s%s", opt_bool(r->varies), r->portmap ? "" : "?",
              protocols & PORTMAP_UPNP ? "U" : "", protocols & PORTMAP_PMP ? "M" : "",
              protocols & PORTMAP_PCP ? "C" : "");
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
        if (!r->global[slot].family)
            continue;
        char endpoint[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(r->global + slot, endpoint, sizeof endpoint);
        fd_printf(2, " v%ua=%s", slot == NETADDR_V4 ? 4u : 6u, endpoint);
    }
    if (r->captive)
        fd_printf(2, " captiveportal=%s", opt_bool(r->captive));
    fd_printf(2, " derp=%u", r->home);
    if (r->home) {
        fd_printf(2, " derpdist=");
        log_distances(r);
    }
    fd_printf(2, "\n");
}

/* Probe for a captive portal in standalone netcheck.
 * After Tailscale net/captivedetection. SPDX-License-Identifier: BSD-3-Clause. */
#define _GNU_SOURCE
#include "cli/cli_netcheck_portal.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "base/opt_bool.h"
#include "httpc/captive.h"
#include "httpc/httpc.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include "proto/http1.h"
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

enum {
    PORTAL_INTERFACES = 16,
    PORTAL_DELAY_MS = 200
};
struct portal_job {
    struct httpc exchange;
    struct http1_captive captive;
    unsigned sample;
    uint8_t challenged;
    char challenge[64], response[128];
    uint8_t tx[CAPTIVE_TX_SIZE];
};
static struct {
    magic_check_log *log;
    const struct netmap *map;
    struct loop_timer delay;
    uint64_t deadline;
    uint16_t preferred;
    unsigned portals, active, preferred_portals, derp_portals;
    unsigned interfaces, interface;
    uint8_t result, waiting;
    char portal_if[PORTAL_INTERFACES][IF_NAMESIZE];
    const char *hosts[CAPTIVE_PROBES];
    struct portal_job jobs[CAPTIVE_PROBES];
} portal;

static void queue_portals(void);

void cli_netcheck_portal_cancel(void)
{
    loop_timer_stop(&portal.delay);
    for (unsigned i = 0; i < CAPTIVE_PROBES; i++)
        httpc_cancel(&portal.jobs[i].exchange);
    portal.active = 0;
    if (portal.waiting)
        loop_stop();
}

static void check_response(struct portal_job *job, unsigned status, const char *error)
{
    if (!status) {
        if (portal.log) {
            const char *host = portal.hosts[job->sample];
            const char *provider = job->challenged ? "DERPMapOther" : "Tailscale";
            if (job->sample < portal.preferred_portals)
                provider = "DERPMapPreferred";
            portal.log("[v1] checkCaptivePortalEndpoint failed with endpoint "
                       "Endpoint{URL=\"http://%s/generate_204\", StatusCode=204, "
                       "ExpectedContent=\"\", SupportsTailscaleChallenge=%s, Provider=%s}: "
                       "Get \"http://%s%s\": %s",
                       host, job->challenged ? "true" : "false", provider, host,
                       job->captive.target, error);
        }
        return;
    }
    if (status != 204) {
        if (portal.log)
            portal.log("[v1] unexpected status code in captive portal response: want=204, got=%u",
                       status);
    } else if (!job->challenged)
        return;
    else {
        char expected[sizeof job->challenge + sizeof "response "];
        fmt(expected, sizeof expected, "response %s", job->challenge);
        if (!strcmp(job->response, expected))
            return;
        if (portal.log) {
            char want[sizeof expected * 4 + 3], got[sizeof job->response * 4 + 3];
            flag_quote(want, sizeof want, expected);
            flag_quote(got, sizeof got, job->response);
            portal.log("captive portal check response did not contain expected "
                       "X-Tailscale-Response header: want=%s, got=%s",
                       want, got);
        }
    }
    portal.result = OPT_TRUE;
    if (portal.log)
        portal.log("DetectCaptivePortal(found=true,ifName=%s)", portal.portal_if[portal.interface]);
}

static void portal_done(void *ctx, unsigned status, const char *error)
{
    struct portal_job *job = ctx;
    portal.active--;
    check_response(job, status, error);
    if (portal.result == OPT_TRUE)
        cli_netcheck_portal_cancel();
    else if (!portal.active) {
        portal.interface++;
        queue_portals();
    }
}

static int portal_header(void *ctx, const char *name, const char *value)
{
    struct portal_job *job = ctx;
    if (!strcmp(name, "x-tailscale-response") && !*job->response)
        fmt_copy(job->response, sizeof job->response, value);
    return 0;
}

static int start_portal(struct portal_job *job, unsigned index, uint32_t ms)
{
    const char *host = portal.hosts[index];
    job->sample = index;
    job->challenged = index < portal.derp_portals;
    job->response[0] = 0;
    fmt(job->challenge, sizeof job->challenge, "ts_%s", host);
    const struct httpc_handler handler = {.header = portal_header, .done = portal_done, .ctx = job};
    const struct httpc_request request = {
        .host = host,
        .port = 80,
        .headers_only = 1,
        .head = http1_captive_request(&job->captive, host, job->challenged ? job->challenge : NULL),
        .timeouts.total_ms = ms < CAPTIVE_TIMEOUT_MS ? ms : CAPTIVE_TIMEOUT_MS};
    return httpc_start(&job->exchange, &request, &handler, NULL, job->tx, sizeof job->tx);
}

static void queue_portals(void)
{
    unsigned count = portal.portals;
    while (portal.interface < portal.interfaces) {
        uint64_t now = loop_now();
        if (now >= portal.deadline)
            break;
        if (portal.log) {
            portal.log("[v2] attempting to do captive portal detection on interface %s",
                       portal.portal_if[portal.interface]);
            portal.log("[v2] %u available captive portal detection endpoints; trying %u", count,
                       count);
        }
        for (unsigned i = 0; i < count; i++)
            if (!start_portal(&portal.jobs[i], i, (uint32_t)(portal.deadline - now)))
                portal.active++;
        if (portal.active)
            return;
        portal.interface++;
    }
    if (portal.log)
        portal.log("DetectCaptivePortal(found=false)");
    cli_netcheck_portal_cancel();
}

static void add_portal(const char *host)
{
    if (portal.portals < CAPTIVE_PROBES)
        portal.hosts[portal.portals++] = host;
}

static void collect_portals(const struct netmap *m, uint16_t preferred)
{
    for (int first = 1; first >= 0; first--) {
        for (const struct nm_region *g = netmap_regions(m); g; g = netmap_next(m, g)) {
            if (g->avoid || g->no_measure || (g->region_id == preferred) != first)
                continue;
            for (const struct nm_derp_node *n = netmap_first(m, g->nodes); n; n = netmap_next(m, n))
                if (n->ipv4.len && n->port80)
                    add_portal(netmap_string(m, n->ipv4));
        }
        if (first)
            portal.preferred_portals = portal.portals;
    }
    portal.derp_portals = portal.portals;
    add_portal("controlplane.tailscale.com");
    add_portal("login.tailscale.com");
}

static void portal_interface(void *ctx, const char *name, const struct netlink_address *address)
{
    (void)ctx;
    (void)address;
    static const char *const excluded[] = {"tailscale", "tun", "tap",  "docker",
                                           "kube",      "wg",  "ipsec"};
    if (portal.interfaces == PORTAL_INTERFACES)
        return;
    for (unsigned i = 0; i < portal.interfaces; i++)
        if (!strcmp(portal.portal_if[i], name))
            return;
    for (size_t i = 0; i < sizeof excluded / sizeof excluded[0]; i++)
        if (!strncasecmp(name, excluded[i], strlen(excluded[i])))
            return;
    fmt_copy(portal.portal_if[portal.interfaces++], IF_NAMESIZE, name);
}

static void detect(struct loop_timer *timer)
{
    loop_timer_stop(timer);
    if (loop_now() >= portal.deadline || (!portal.log && magic_check_stun_done())) {
        cli_netcheck_portal_cancel();
        return;
    }
    portal.result = OPT_FALSE;
    (void)netlink_local_visit(portal_interface, NULL);
    if (!portal.interfaces) {
        if (portal.log)
            portal.log("[v2] DetectCaptivePortal: no interfaces up, returning false");
        cli_netcheck_portal_cancel();
        return;
    }
    collect_portals(portal.map, portal.preferred);
    queue_portals();
}

void cli_netcheck_portal_arm(const struct netmap *map, uint64_t deadline, uint16_t preferred,
                             magic_check_log *log)
{
    memset(&portal, 0, (size_t)((char *)portal.jobs - (char *)&portal));
    portal.map = map;
    portal.deadline = deadline;
    portal.preferred = preferred;
    portal.log = log;
    portal.delay.cb = detect;
    loop_timer_set(&portal.delay, PORTAL_DELAY_MS);
}

uint8_t cli_netcheck_portal_wait(void)
{
    if (portal.delay.when && !portal.log && magic_check_stun_done())
        loop_timer_stop(&portal.delay);
    if (portal.delay.when || portal.active) {
        portal.waiting = 1;
        if (loop_run())
            cli_netcheck_portal_cancel();
        portal.waiting = 0;
    }
    return portal.result;
}

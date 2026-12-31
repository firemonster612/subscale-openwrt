/* Probe for portals after two seconds of impaired connectivity in IPN Running.
 * After Tailscale feature/captiveportal and net/captivedetection. Copyright (c)
 * Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_captive.h"
#include "base/lit.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "httpc/captive.h"
#include "httpc/httpc.h"
#include "ipn/ipn.h"
#include "ipn/ipn_state.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "os/netmon.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>

enum {
    CAPTIVE_DELAY_MS = 2000
};
struct portal_probe {
    struct httpc exchange;
    struct captive_probe check;
    uint8_t tx[CAPTIVE_TX_SIZE];
};
static struct portal_probe probes[CAPTIVE_PROBES];
static unsigned pending;
static int probe_again;
static void start(struct loop_timer *timer);
static struct loop_timer detect = {.cb = start};

static int enabled(void)
{
    const struct netmap *m = ipn_netmap();
    return ipn_current_prefs()->want_running &&
        !netmap_node_has_cap(m, m ? netmap_self(m) : NULL, "disable-captive-portal-detection");
}

static int connectivity_impacted(void)
{
    uint64_t visible = health_visible() & ~HEALTH_BIT(CAPTIVE_PORTAL);
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        if ((visible >> id & 1) && health_warnables[id].impacts_connectivity)
            return 1;
    const struct netmap *m = ipn_netmap();
    const struct nm_state *s = m ? netmap_state(m) : NULL;
    if (!s || !s->display_messages.len)
        return 0;
    const char *messages = netmap_string(m, s->display_messages), *msg;
    size_t cursor = 0, len;
    while ((msg = json_value_item(messages, s->display_messages.len, &cursor, &len))) {
        size_t n;
        const char *impact = json_value_member(msg, len, "ImpactsConnectivity", &n);
        if (impact && IS_LIT(impact, n, "true"))
            return 1;
    }
    return 0;
}

static void cancel(void)
{
    loop_timer_stop(&detect);
    if (pending)
        for (unsigned i = 0; i < CAPTIVE_PROBES; i++)
            httpc_cancel(&probes[i].exchange);
    pending = 0;
    probe_again = 0;
}

static void result(int found)
{
    int again = probe_again;
    cancel();
    if (found && !health_is_unhealthy(HEALTH_CAPTIVE_PORTAL))
        metric_inc(CAPTIVE_PORTAL_DETECTED);
    health_set_if(HEALTH_CAPTIVE_PORTAL, found);
    if (again)
        loop_timer_set(&detect, CAPTIVE_DELAY_MS);
}

static void done(void *ctx, unsigned status, const char *error)
{
    (void)error;
    int found = captive_probe_found(ctx, status);
    if (found || pending == 1)
        result(found);
    else
        pending--;
}

static void start(struct loop_timer *timer)
{
    timer->when = 0;
    if (ipn_state() != IPN_RUNNING || !enabled() || !connectivity_impacted())
        return;
    if (netmon_can_probe_captive()) {
        const char *hosts[CAPTIVE_PROBES];
        unsigned count = captive_endpoints(ipn_netmap(), magic_preferred_derp(), hosts);
        for (unsigned i = 0; i < count; i++) {
            struct portal_probe *p = &probes[pending];
            if (!captive_probe_start(&p->check, &p->exchange, hosts[i], CAPTIVE_TIMEOUT_MS, done,
                                     p->tx))
                pending++;
        }
    }
    if (!pending)
        result(0);
}

void ipn_captive_state_changed(void)
{
    if (ipn_state() != IPN_RUNNING || !enabled())
        cancel();
}

void ipn_captive_health(void)
{
    int running = ipn_state() == IPN_RUNNING;
    int impacted = running && connectivity_impacted();
    if (!impacted || !enabled()) {
        cancel();
        if (running && !impacted)
            health_clear(HEALTH_CAPTIVE_PORTAL);
    } else if (pending) {
        probe_again = 1;
    } else if (!detect.when) {
        loop_timer_set(&detect, CAPTIVE_DELAY_MS);
    }
}

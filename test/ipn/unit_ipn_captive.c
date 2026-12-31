/* Connectivity trouble starts the delayed probe. Finding a portal sets the warning. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/lit.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "httpc/captive.h"
#include "httpc/httpc.h"
#include "ipn/ipn.h"
#include "ipn/ipn_captive.h"
#include "ipn/ipn_state.h"
#include "netmap/netmap.h"
#include "os/netmon.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>

static struct httpc_handler probe;
static unsigned attempts;
static enum ipn_state state = IPN_RUNNING;
static const struct netmap *map;

const struct netmap *__wrap_ipn_netmap(void)
{
    return map;
}
WRAP_STUB(ipn_netmap);

enum ipn_state __wrap_ipn_state(void)
{
    return state;
}
WRAP_STUB(ipn_state);

const struct ipn_prefs *__wrap_ipn_current_prefs(void)
{
    static const struct ipn_prefs prefs = {.want_running = 1};
    return &prefs;
}
WRAP_STUB(ipn_current_prefs);

int __wrap_netmon_can_probe_captive(void)
{
    return 1;
}
WRAP_STUB(netmon_can_probe_captive);

int __wrap_httpc_start(struct httpc *c, const struct httpc_request *r,
                       const struct httpc_handler *h, uint8_t *buffer, uint8_t *tx, size_t cap)
{
    (void)c;
    CHECK(r->headers_only && r->skip_long_headers && !buffer && tx && cap == CAPTIVE_TX_SIZE);
    if (attempts++)
        return -1;
    probe = *h;
    return 0;
}
WRAP_STUB(httpc_start);

int main(void)
{
    CHECK(!loop_init());
    health_watch(ipn_captive_health);
    health_set(HEALTH_FORWARDING, NULL);
    loop_drive(1999);
    CHECK_INT(attempts, 0);
    loop_drive(1);
    CHECK(attempts > 0 && probe.done);
    CHECK(!(health_visible() & HEALTH_BIT(CAPTIVE_PORTAL)));
    probe.done(probe.ctx, 302, NULL);
    CHECK(health_visible() & HEALTH_BIT(CAPTIVE_PORTAL));
    _Alignas(4) uint8_t arena[1024];
    struct netmap disabled;
    netmap_init(&disabled, arena, sizeof arena);
    CHECK(!netmap_feed(
        &disabled,
        (const uint8_t *)LIT(
            "{\"Node\":{\"ID\":1,\"CapMap\":{\"disable-captive-portal-detection\":[]}}}")));
    CHECK(netmap_end(&disabled) >= 0);
    map = &disabled;
    unsigned old_attempts = attempts;
    ipn_captive_state_changed();
    loop_drive(4000);
    CHECK_INT(attempts, old_attempts);
    CHECK(health_visible() & HEALTH_BIT(CAPTIVE_PORTAL));

    state = IPN_STOPPED;
    ipn_captive_state_changed();
    health_clear(HEALTH_FORWARDING);
    loop_drive(4000);
    CHECK(health_visible() & HEALTH_BIT(CAPTIVE_PORTAL));

    state = IPN_RUNNING;
    ipn_captive_health();
    CHECK(!(health_visible() & HEALTH_BIT(CAPTIVE_PORTAL)));
    return 0;
}

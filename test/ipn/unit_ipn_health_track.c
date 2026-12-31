/* health.Tracker's builtin Warnables on virtual time, with the backend's prefs, state and
 * login error answered here (WRAP_unit_ipn_health_track): the map poll's grace and delay, and
 * what stopping keeps. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>

static struct ipn_prefs prefs;
static enum ipn_state state;

const struct ipn_prefs *__wrap_ipn_current_prefs(void)
{
    return &prefs;
}
WRAP_STUB(ipn_current_prefs);

enum ipn_state __wrap_ipn_state(void)
{
    return state;
}
WRAP_STUB(ipn_state);

const char *__wrap_ipn_login_error(void)
{
    return "";
}
WRAP_STUB(ipn_login_error);

int __wrap_ipn_forwarding_broken(void)
{
    return 0;
}
WRAP_STUB(ipn_forwarding_broken);

void __wrap_ipn_notify_health(void)
{
}
WRAP_STUB(ipn_notify_health);

static void set_running(int want, enum ipn_state next)
{
    prefs.want_running = want;
    state = next;
    ipn_health_state();
}

static int shown(enum health_id id)
{
    return (health_visible() >> id & 1) != 0;
}

/* The first self-check past the poll's grace period starts the eight-minute delay.
 * Stopping and restarting then preserves BrokenSince. */
static void map_poll(void)
{
    set_running(1, IPN_STARTING);
    ipn_health_map_poll(NULL, 1);
    loop_drive(1000);
    ipn_health_map_poll(NULL, 0);
    loop_drive(59 * 1000 + 8 * 60 * 1000 - 1);
    CHECK(!shown(HEALTH_MAP_POLL));
    loop_drive(1);
    CHECK(shown(HEALTH_MAP_POLL));
    struct gotime broke = *health_since(HEALTH_MAP_POLL);

    set_running(0, IPN_STOPPED);
    CHECK_INT(health_visible(), HEALTH_BIT(STOPPED));
    loop_drive(60000);
    set_running(1, IPN_STARTING);
    CHECK(shown(HEALTH_MAP_POLL) && shown(HEALTH_WARMING) && !shown(HEALTH_STOPPED));
    CHECK(health_since(HEALTH_MAP_POLL)->sec == broke.sec);
    loop_drive(5000);
    CHECK_INT(health_visible(), HEALTH_BIT(MAP_POLL));
    ipn_health_map_poll(NULL, 1);
    CHECK_INT(health_visible(), 0);
}

static void stalled_map(void)
{
    ipn_health_map_poll(NULL, 1);
    loop_drive(120000);
    CHECK(!shown(HEALTH_MAP_TIMEOUT));
    ipn_health_map_poll(NULL, 0);
    loop_drive(6000);
    ipn_health_check();
    CHECK(shown(HEALTH_MAP_TIMEOUT));
    CHECK_STR(health_arg(HEALTH_MAP_TIMEOUT), "2m6s");
    ipn_health_map_poll(NULL, 1);
    CHECK(!shown(HEALTH_MAP_TIMEOUT));
}

#ifndef UTS_OMIT_ADVERTISEEXITNODE
static void exit_snat(void)
{
    prefs.no_snat = 1;
    ipn_health_check();
    CHECK(!shown(HEALTH_EXIT_SNAT));
    CHECK(!ipn_prefs_set_advertise_exit(&prefs, 1));
    ipn_health_check();
    CHECK(shown(HEALTH_EXIT_SNAT));
    prefs.no_snat = 0;
    ipn_health_check();
    CHECK(!shown(HEALTH_EXIT_SNAT));
}
#endif

static void (*const tests[])(void) = {
    map_poll,
    stalled_map,
#ifndef UTS_OMIT_ADVERTISEEXITNODE
    exit_snat,
#endif
};

int main(void)
{
    CHECK(!loop_init());
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    ipn_health_reset();
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++)
        tests[i]();
    return 0;
}

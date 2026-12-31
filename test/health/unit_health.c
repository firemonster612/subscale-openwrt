/* Drive the Warnable registry on virtual time: BrokenSince, arguments, delays, dependencies
 * and the changes it publishes. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <stdint.h>
#include <string.h>

static unsigned published;
static void count_published(void)
{
    published++;
}

/* Every Warnable healthy, and that published. */
static void clear_all(void)
{
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        health_clear(id);
    loop_drive(1);
}

static int64_t since(enum health_id id)
{
    return health_since(id)->sec;
}

/* BrokenSince is when the producer pushed, not when something first read it. */
static void broken_since_is_the_push(void)
{
    clear_all();
    health_set(HEALTH_STORE, "disk full");
    int64_t at = since(HEALTH_STORE);
    test_clock_skip(5000);
    CHECK(health_visible() & HEALTH_BIT(STORE));
    CHECK_INT(since(HEALTH_STORE), at);
    health_set(HEALTH_STORE, "disk on fire");
    CHECK_INT(since(HEALTH_STORE), at);
    CHECK_STR(health_arg(HEALTH_STORE), "disk on fire");
    health_clear(HEALTH_STORE);
    CHECK(!(health_visible() & HEALTH_BIT(STORE)));
    health_set(HEALTH_STORE, "again");
    CHECK_INT(since(HEALTH_STORE), at + 5);
}

static void argument_is_bounded(void)
{
    clear_all();
    char long_arg[2 * HEALTH_TEXT_MAX];
    memset(long_arg, 'x', sizeof long_arg - 1);
    long_arg[sizeof long_arg - 1] = 0;
    health_set(HEALTH_ROUTER, long_arg);
    const size_t cap = sizeof((struct health_args *)0)->ROUTER - 1;
    CHECK_INT(strlen(health_arg(HEALTH_ROUTER)), cap);
    char text[HEALTH_TEXT_MAX];
    CHECK_INT(health_text(HEALTH_ROUTER, text), cap);
    /* The same argument again, cut the same way, is no change. */
    loop_drive(1);
    unsigned before = published;
    health_set(HEALTH_ROUTER, long_arg);
    loop_drive(1);
    CHECK_INT(published, before);
}

static void delay_and_dependencies(void)
{
    clear_all();
    published = 0;
    health_set(HEALTH_MAP_POLL, NULL);
    health_set(HEALTH_LOGIN, "no route");
    health_set(HEALTH_STOPPED, "Stopped");
    loop_drive(1);
    CHECK_INT(published, 1);
    CHECK_INT(health_visible(), HEALTH_BIT(STOPPED));
    health_clear(HEALTH_STOPPED);
    loop_drive(1);
    CHECK_INT(published, 2);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN));
    /* not-in-map-poll shows 8 minutes after it broke, published by the registry's timer. */
    loop_drive(8 * 60 * 1000 - 3);
    CHECK_INT(published, 2);
    loop_drive(2);
    CHECK_INT(published, 3);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN) | HEALTH_BIT(MAP_POLL));
    health_set(HEALTH_NETWORK, NULL);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN));
    loop_drive(4999);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN));
    loop_drive(1);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN) | HEALTH_BIT(NETWORK));
    health_clear(HEALTH_NETWORK);
    CHECK_INT(health_visible(), HEALTH_BIT(LOGIN) | HEALTH_BIT(MAP_POLL));
}

int main(void)
{
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        CHECK(health_warnables[id].depends_on < UINT64_C(1) << id);
    CHECK(!loop_init());
    health_watch(count_published);
    broken_since_is_the_push();
    argument_is_bounded();
    delay_and_dependencies();
    return 0;
}

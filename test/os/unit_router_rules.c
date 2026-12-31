/* Restoring removed Linux policy rules under a rate limit. */
#define _GNU_SOURCE
#include "base/log.h"
#include "netmon_fixture.h"
#include "os/router_rules_internal.h"

static char logged[256];
static void capture(const char *line, size_t n)
{
    size_t at = strlen(logged);
    if (n < sizeof logged - at) {
        memcpy(logged + at, line, n);
        logged[at + n] = 0;
    }
}
/* router_rules restores deleted rules with credit-limited retries, through the same fake
 * kernel; shutdown restores nothing and cancels a pending restoration. */
static void test_router_rules_restore(void)
{
    struct router_rules rules = {.base = 5200, .policy = true, .v6 = true};
    CHECK(!router_rules_monitor(FAKE_NETLINK_FD, &rules));
    log_printf_tap(capture);
    netmon_fixture_lose = true;
    netmon_fixture_drive_for(RTM_DELRULE, 2000);
    log_printf_tap(NULL);
    CHECK(strstr(
        logged,
        "monitor: error from link monitor: netlink receive: recvmsg: no buffer space available"));
    CHECK(netmon_fixture_rules_added == 8); /* ENOBUFS lost the deletion, including its priority. */
    router_rules_stop();
    netmon_fixture_lose = true;
    netmon_fixture_drive_for(RTM_DELRULE, 2000);
    CHECK(netmon_fixture_rules_added == 8); /* Shutdown must not restore deleted rules. */
    netmon_fixture_rules_added = 0;
    CHECK(!router_rules_monitor(FAKE_NETLINK_FD, &rules));
    for (unsigned i = 0; i < 10; i++) {
        netmon_fixture_drive_for(RTM_DELRULE, 249);
        CHECK(netmon_fixture_rules_added == i * 8);
        netmon_fixture_drive_for(RTM_DELRULE, 1);
        CHECK(netmon_fixture_rules_added == (i + 1) * 8);
    }
    /* The eleventh reservation waits for credit; duplicate deletes coalesce. */
    netmon_fixture_drive_for(RTM_DELRULE, 2749);
    CHECK(netmon_fixture_rules_added == 80);
    netmon_fixture_drive_for(RTM_DELRULE, 1);
    CHECK(netmon_fixture_rules_added == 88);
    netmon_fixture_drive_for(RTM_DELRULE, 1);
    router_rules_stop();
    netmon_fixture_drive_for(RTM_DELRULE, 6000);
    CHECK(netmon_fixture_rules_added == 88); /* Shutdown cancels a pending restoration. */
}

int main(void)
{
    CHECK(!loop_init());
    CHECK(!netmon_start("ts0"));
    test_router_rules_restore();
    netmon_close();
    close(netmon_fixture_transmit_fd);
    return 0;
}

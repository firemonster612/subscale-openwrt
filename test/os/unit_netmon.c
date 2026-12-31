/* Exercise snapshot classification and debounce through the kernel socket seam. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "netmon_fixture.h"
#include "os/router_rules_internal.h"

static unsigned calls, rule_calls;
static struct netlink_change last;
static uint32_t last_priority;

static void rule_deleted(uint32_t priority)
{
    last_priority = priority;
    rule_calls++;
}
static void changed(const struct netlink_change *change)
{
    last = *change;
    calls++;
}
static void drive(unsigned type)
{
    netmon_fixture_drive_for(type, 1100);
}
static void test_snapshot_retry(void)
{
    unsigned before = calls;
    netmon_fixture_interrupted = true;
    drive(RTM_NEWADDR);
    CHECK(calls == before && last.any_up);
    CHECK_STR(netmon_default_interface(), "eth0");
    netmon_fixture_interrupted = false;
    netmon_fixture_renewed = false;
    loop_drive(1100);
    CHECK(calls == before + 1 && last.any_up && last.ips_changed);
}

static bool snapshot_has_address(unsigned index, unsigned final)
{
    for (size_t i = 0; i < last.address_count; i++)
        if (last.addresses[i].index == index && last.addresses[i].prefix.ip[3] == final)
            return true;
    return false;
}
static void test_snapshot_capacity(void)
{
    netmon_fixture_crowded = true;
    netmon_fixture_route_index = 66;
    CHECK(!netmon_start("ts0"));
    CHECK(last.initial && last.any_up && last.address_count == 128);
    CHECK_STR(netmon_default_interface(), "uplink");
    CHECK(snapshot_has_address(1, 1) && snapshot_has_address(65, 3) && snapshot_has_address(66, 4));
    unsigned before = calls;
    netmon_fixture_renewed = true;
    drive(RTM_NEWADDR);
    CHECK(calls == before + 1 && last.rebind && snapshot_has_address(66, 5));
    netmon_close();
    close(netmon_fixture_transmit_fd);
}

static void test_netlink_lengths(void)
{
    const uint32_t lengths[] = {1, sizeof(struct nlmsghdr) - 1, 8193, UINT32_MAX};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        netmon_fixture_event_length = lengths[i];
        alarm(2);
        netmon_fixture_drive_for(RTM_NEWADDR, 1);
        alarm(0);
        netmon_fixture_dump_length = lengths[i];
        CHECK(netlink_dump(RTM_GETLINK, sizeof(struct ifinfomsg), NULL, NULL) == EPROTO);
        netmon_fixture_dump_length = 0;
    }
    netmon_fixture_event_length = 0;
}

/* The first snapshot publishes once, and the monitor joins every group it reads. */
static void test_start(void)
{
    CHECK(!netmon_start("ts0"));
    CHECK(calls == 1 && last.initial && last.rebind && last.any_up);
    CHECK(netmon_fixture_groups == (1u | 0x10u | 0x100u | 0x40u | 0x400u | 0x80u));
}
/* Queued changes publish at the one-second boundary, not before. */
static void test_debounce(void)
{
    calls = 0;
    netmon_fixture_metadata = true;
    netmon_fixture_drive_for(RTM_NEWLINK, 1);
    CHECK(calls == 1 && !last.rebind);
    netmon_fixture_metadata = false;
    netmon_fixture_drive_for(RTM_NEWLINK, 998);
    CHECK(calls == 1);
    netmon_fixture_drive_for(RTM_NEWLINK, 1);
    CHECK(calls == 2);
}
/* A route event that changes nothing publishes nothing. */
static void test_unchanged_route(void)
{
    drive(RTM_NEWROUTE);
    calls = 0;
    drive(RTM_NEWROUTE);
    CHECK(!calls);
}
/* Link metadata and an extra link publish without a rebind. */
static void test_metadata_only(void)
{
    calls = 0;
    netmon_fixture_metadata = true;
    drive(RTM_NEWLINK);
    CHECK(calls == 1 && !last.rebind && !last.ips_changed && last.any_up);
    netmon_fixture_extra_link = true;
    drive(RTM_NEWLINK);
    CHECK(calls == 2 && !last.rebind);
}
/* Moving the default route rebinds, both ways; removing the extra link does not. */
static void test_default_route(void)
{
    calls = 0;
    netmon_fixture_route_index = 3;
    drive(RTM_NEWROUTE);
    CHECK(calls == 1 && last.rebind && last.default_changed && !last.ips_changed);
    netmon_fixture_route_index = 1;
    drive(RTM_NEWROUTE);
    CHECK(calls == 2 && last.rebind && last.default_changed && !last.ips_changed);
    netmon_fixture_extra_link = false;
    drive(RTM_DELLINK);
    CHECK(calls == 3 && !last.rebind);
}
static void test_address_renewal(void)
{
    calls = 0;
    netmon_fixture_renewed = true;
    drive(RTM_NEWADDR);
    CHECK(calls == 1 && last.rebind && last.ips_changed && !last.default_changed);
}
/* Changes to our own tunnel, its MTU or its addresses, publish nothing. */
static void test_tunnel_ignored(void)
{
    calls = 0;
    netmon_fixture_tunnel_mtu = true;
    drive(RTM_NEWLINK);
    netmon_fixture_tunnel_changed = true;
    drive(RTM_NEWADDR);
    CHECK(!calls);
}
static void test_wan_flap(void)
{
    calls = 0;
    netmon_fixture_wan_up = false;
    drive(RTM_NEWLINK);
    CHECK(calls == 1 && !last.any_up && !last.rebind && last.protocols_changed);
    netmon_fixture_wan_up = true;
    drive(RTM_NEWLINK);
    CHECK(calls == 2 && last.any_up && last.rebind);
}
/* A deleted rule goes to the rule watcher, not the change subscribers. */
static void test_rule_deletion(void)
{
    calls = 0;
    CHECK(!netmon_watch_rules(rule_deleted));
    drive(RTM_DELRULE);
    CHECK(!calls && rule_calls == 1 && last_priority == 5210);
    netmon_unwatch_rules(rule_deleted);
}
static void rule_decode_policies(void)
{
    static const struct {
        size_t width;
        bool trailing, delivers;
        uint32_t priority;
    } cases[] = {{4, false, true, 2001}, {8, false, true, 0}, {4, true, false, 0}};
    netmon_fixture_mwan3 = true;
    netmon_fixture_rule_priority = 2001;
    CHECK(!netmon_watch_rules(rule_deleted));
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        netmon_fixture_rule_width = cases[i].width;
        netmon_fixture_rule_trailing = cases[i].trailing;
        struct router_rules rules = {.base = 5200};
        CHECK(!router_rules_query(FAKE_NETLINK_FD, &rules, AF_INET) && rules.base == 1300);
        unsigned before = rule_calls;
        drive(RTM_DELRULE);
        CHECK(rule_calls == before + cases[i].delivers);
        if (cases[i].delivers)
            CHECK(last_priority == cases[i].priority);
    }
    netmon_unwatch_rules(rule_deleted);
    netmon_fixture_rule_width = sizeof(uint32_t);
    netmon_fixture_rule_priority = 5210;
    netmon_fixture_rule_trailing = netmon_fixture_mwan3 = false;
}
/* A long wall-clock jump rebinds; a short one is only reported. */
static void test_clock_jump(void)
{
    calls = 0;
    test_clock_jump_wall(600000);
    drive(RTM_NEWROUTE);
    CHECK(calls == 1 && last.rebind && last.jump_ms >= 600000 && !last.ips_changed);
    test_clock_jump_wall(30000);
    drive(RTM_NEWROUTE);
    CHECK(calls == 2 && !last.rebind && last.jump_ms >= 30000);
}
int main(void)
{
    CHECK(!loop_init());
    CHECK(!netmon_watch(changed));
    test_start();
    test_debounce();
    test_unchanged_route();
    test_metadata_only();
    test_default_route();
    test_address_renewal();
    test_tunnel_ignored();
    test_wan_flap();
    test_rule_deletion();
    rule_decode_policies();
    test_clock_jump();
    test_snapshot_retry();
    test_netlink_lengths();
    netmon_close();
    close(netmon_fixture_transmit_fd);
    test_snapshot_capacity();
    netmon_unwatch(changed);
    return 0;
}

/* Exercise router error handling at the kernel netlink boundary. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "os/router.h"
#include "router_fixture.h"
#include <stdio.h>
#include <stdlib.h>

/* Each set sends only the difference from the last one, whatever the order. */
static void test_route_diff(void)
{
    enum {
        N = 2000
    };
    static struct netprefix want[N + 2];
    for (size_t i = 0; i < N + 2; i++)
        want[i] = (struct netprefix){
            .family = AF_INET, .bits = 32, .ip = {100, 64, (uint8_t)(i >> 8), (uint8_t)i}};
    struct router_config cfg = {.routes = want, .route_count = N};
    CHECK(router_init(NULL) == 0);
    router_fixture_route_adds = router_fixture_route_deletes = 0;
    CHECK(router_set(&cfg) == 0 && router_fixture_route_adds == N &&
          router_fixture_route_deletes == 0);
    for (size_t i = 0; i < N / 2; i++) { /* the same set, reversed */
        struct netprefix p = want[i];
        want[i] = want[N - 1 - i];
        want[N - 1 - i] = p;
    }
    CHECK(router_set(&cfg) == 0 && router_fixture_route_adds == N &&
          router_fixture_route_deletes == 0);
    want[7] = want[N]; /* one peer leaves, another arrives */
    CHECK(router_set(&cfg) == 0 && router_fixture_route_adds == N + 1 &&
          router_fixture_route_deletes == 1);
    want[N + 1] = want[3]; /* a repeat is added once */
    cfg.route_count = N + 2;
    CHECK(router_set(&cfg) == 0 && router_fixture_route_adds == N + 1 &&
          router_fixture_route_deletes == 1);
    cfg.route_count = 0;
    CHECK(router_set(&cfg) == 0 && router_fixture_route_deletes == N + 1);
    CHECK(router_close() == 0);
}

static void test_full_cleanup_queue(void)
{
    struct netprefix want[ROUTER_MAX_LOCAL_ROUTES];
    for (size_t i = 0; i < ROUTER_MAX_LOCAL_ROUTES; i++)
        want[i] = (struct netprefix){.family = AF_INET, .bits = 32, .ip = {198, 18, 0, (uint8_t)i}};
    struct router_config cfg = {.local_routes = want, .local_route_count = ROUTER_MAX_LOCAL_ROUTES};
    CHECK(!router_init(NULL));
    CHECK(!router_set(&cfg));
    for (size_t i = 0; i < ROUTER_MAX_LOCAL_ROUTES; i++)
        want[i].ip[2] = 1;
    router_fixture_fail_once_type = RTM_NEWROUTE;
    CHECK(router_set(&cfg) == EPERM);
    unsigned before = router_fixture_route_deletes;
    router_fixture_fail_once_type = RTM_DELROUTE;
    CHECK(router_set(NULL) == EPERM);
    CHECK(!router_set(NULL));
    /* Every installed route was eventually deleted, with one extra attempt. */
    CHECK(router_fixture_route_deletes - before == 2 * ROUTER_MAX_LOCAL_ROUTES);
    CHECK(!router_close());
}

static void test_rule_queries(void)
{
    const struct netprefix want[] = {
        {.family = AF_INET, .bits = 24, .ip = {192, 0, 2}},
        {.family = AF_INET6, .bits = 32, .ip = {0x20, 0x01, 0x0d, 0xb8}},
    };
    struct router_config cfg = {.routes = want, .route_count = 2};
    const struct {
        unsigned family, failures, queries, table4, table6;
        int error;
        bool ipv6_off;
    } cases[] = {
        {AF_INET, 1, 2, 52, 52, EINTR, false},
        {AF_INET6, 1, 2, 52, 52, EINTR, false},
        {AF_INET, 1, 1, RT_TABLE_MAIN, RT_TABLE_MAIN, EPERM, false},
        {AF_INET6, 1, 1, 52, 0, EPERM, false},
        {AF_INET, 3, 3, RT_TABLE_MAIN, RT_TABLE_MAIN, EINTR, false},
        {AF_INET, 1, 1, RT_TABLE_MAIN, RT_TABLE_MAIN, EOPNOTSUPP, false},
        {AF_INET, 0, 1, 52, 0, 0, true},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        router_fixture_dump_family = cases[i].family;
        router_fixture_dump_error = cases[i].error;
        router_fixture_dump_failures = cases[i].failures;
        memset(router_fixture_queries, 0, sizeof router_fixture_queries);
        memset(router_fixture_route_tables, 0, sizeof router_fixture_route_tables);
        if (cases[i].ipv6_off)
            CHECK(!setenv(router_fixture_ipv6_off_env, "1", 1));
        CHECK(!router_init(NULL));
        CHECK(router_fixture_queries[router_fixture_dump_family == AF_INET6] == cases[i].queries);
        if (cases[i].ipv6_off)
            CHECK(router_fixture_queries[1] == 0);
        CHECK(!router_set(&cfg));
        CHECK(router_fixture_route_tables[0] == cases[i].table4 &&
              router_fixture_route_tables[1] == cases[i].table6);
        CHECK(!router_close());
        if (cases[i].ipv6_off)
            CHECK(!unsetenv(router_fixture_ipv6_off_env));
    }
}

static void close_attempts_every_step(void)
{
    struct netprefix local = {.family = AF_INET, .bits = 24, .ip = {192, 168, 0, 0}};
    struct router_config cfg = {.local_routes = &local, .local_route_count = 1};
    const unsigned failures[] = {16, 33, 25};
    for (size_t i = 0; i < sizeof failures / sizeof *failures; i++) {
        CHECK(router_init(NULL) == 0 && router_set(&cfg) == 0);
        unsigned before = router_fixture_closed, rules = router_fixture_rule_deletes,
                 routes = router_fixture_route_deletes;
        router_fixture_fail_type = failures[i];
        CHECK(router_close() == EPERM && router_fixture_closed == before + 1);
        router_fixture_fail_type = 0;
        CHECK(router_fixture_rule_deletes > rules && router_fixture_route_deletes > routes);
        CHECK(router_close() == 0 && router_fixture_closed == before + 1);
    }
    CHECK(router_init(NULL) == 0 && router_close() == 0);
}

static char logged[1024];
static size_t logged_len;
static void tap(const char *line, size_t n)
{
    router_fixture_request_hash_bytes(line, n);
    if (logged_len + n < sizeof logged) {
        memcpy(logged + logged_len, line, n);
        logged_len += n;
    }
}
/* A failed add names its prefix in the reference's words. */
static void failure_logs(void)
{
    struct netprefix addr = {.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 1}};
    struct netprefix local = {.family = AF_INET, .bits = 24, .ip = {192, 168, 0, 0}};
    struct router_config cfg = {.local_addrs = &addr, .local_addr_count = 1};
    logged_len = 0;
    CHECK(router_init(NULL) == 0);
    router_fixture_fail_once_type = RTM_NEWADDR;
    CHECK(router_set(&cfg) == EPERM);
    CHECK(strstr(logged,
                 "router: addr add failed: adding address 100.64.0.1/32 from tunnel "
                 "interface: operation not permitted\n"));
    cfg = (struct router_config){.local_routes = &local, .local_route_count = 1};
    router_fixture_fail_once_type = RTM_NEWROUTE;
    CHECK(router_set(&cfg) == EPERM);
    CHECK(strstr(logged,
                 "router: THROW ERROR adding 192.168.0.0/24: operation not permitted\n"
                 "router: localRoute add failed: operation not permitted\n"));
    CHECK(router_close() == 0);
}

static void route_limit(void)
{
    static struct netprefix many[ROUTER_MAX_ROUTES + 1];
    for (size_t i = 0; i <= ROUTER_MAX_ROUTES; i++) {
        many[i].family = AF_INET;
        many[i].bits = 32;
        many[i].ip[0] = 10;
        many[i].ip[2] = (uint8_t)(i >> 8);
        many[i].ip[3] = (uint8_t)i;
    }
    CHECK(router_init(NULL) == 0);
    struct router_config cfg = {.routes = many, .route_count = ROUTER_MAX_ROUTES};
    CHECK(router_set(&cfg) == 0);
    cfg.route_count = ROUTER_MAX_ROUTES + 1;
    CHECK(router_set(&cfg) == E2BIG);
    CHECK(router_close() == 0);
}

/* Addresses of both families change beside an IPv6 route and a route with host bits, and a full
 * address cleanup queue drops its oldest entries. */
static void address_changes(void)
{
    struct netprefix addrs[ROUTER_MAX_ADDRS];
    for (size_t i = 0; i < ROUTER_MAX_ADDRS; i++)
        addrs[i] =
            (struct netprefix){.family = AF_INET, .bits = 32, .ip = {100, 64, 1, (uint8_t)i}};
    addrs[1] = (struct netprefix){
        .family = AF_INET6, .bits = 128, .ip = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, [15] = 1}};
    const struct netprefix routes[] = {
        {.family = AF_INET, .bits = 24, .ip = {192, 0, 2, 5}},
        {.family = AF_INET6, .bits = 48, .ip = {0x20, 0x01, 0x0d, 0xb8, 0, 1, [15] = 9}},
    };
    struct router_config cfg = {.local_addrs = addrs,
                                .local_addr_count = ROUTER_MAX_ADDRS,
                                .routes = routes,
                                .route_count = 2};
    CHECK(!router_init(NULL) && !router_set(&cfg));
    for (uint8_t round = 2; round <= 3; round++) {
        for (size_t i = 0; i < ROUTER_MAX_ADDRS; i++)
            addrs[i].ip[addrs[i].family == AF_INET ? 2 : 14] = round;
        router_fixture_fail_once_type = RTM_NEWADDR;
        CHECK(router_set(&cfg) == EPERM);
    }
    CHECK(!router_set(&cfg) && !router_set(NULL) && !router_close());
}

/* A restart that finds Tailscale addresses left on tailscale0 names every one it removes in
 * one line, and a failed removal in the reference's words. */
static void stale_address_logs(void)
{
    struct netprefix addr = {.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 1}};
    struct router_config cfg = {.local_addrs = &addr, .local_addr_count = 1};
    router_fixture_dump_addrs[0] =
        (struct netprefix){.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 99}};
    router_fixture_dump_addrs[1] = (struct netprefix){
        .family = AF_INET6, .bits = 128, .ip = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, [15] = 0x99}};
    router_fixture_dump_addr_count = 2;
    logged_len = 0;
    CHECK(!router_init(NULL) && !router_set(&cfg) && !router_fixture_dump_addr_count);
    CHECK(strstr(logged,
                 "router: router: removed 2 stale Tailscale address(es) from tailscale0 "
                 "left by a previous instance: [100.64.0.99/32 fd7a:115c:a1e0::99/128]\n"));
    CHECK(!router_close());

    router_fixture_dump_addrs[0] =
        (struct netprefix){.family = AF_INET, .bits = 32, .ip = {100, 64, 0, 98}};
    router_fixture_dump_addr_count = 1;
    logged_len = 0;
    CHECK(!router_init(NULL));
    router_fixture_fail_once_type = RTM_DELADDR;
    CHECK(router_set(&cfg) == EPERM);
    CHECK(strstr(logged,
                 "router: router: removing stale address 100.64.0.98/32 from tailscale0 "
                 "failed: deleting address 100.64.0.98/32 from tunnel interface: "
                 "operation not permitted\n"));
    CHECK(!strstr(logged, "removed"));
    router_fixture_dump_addr_count = 0;
    CHECK(!router_close());
}

int main(void)
{
    log_printf_tap(tap);
    test_rule_queries();
    close_attempts_every_step();
    route_limit();
    failure_logs();
    test_route_diff();
    test_full_cleanup_queue();
    address_changes();
    /* Each fingerprint pins the requests and logs at the build's route capacity. */
    fd_printf(2, "router request hash %016llx\n", (unsigned long long)router_fixture_request_hash);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    const uint64_t expected = UTS_HAS_CONN25 ? 0x307a7f5689f101d6u : 0x27d24c0ef2297d26u;
#else
    const uint64_t expected = UTS_HAS_CONN25 ? 0x6ba5a3908ec4515cu : 0x35134dd5c6f29e64u;
#endif
    CHECK(router_fixture_request_hash == expected);
    stale_address_logs();
    return 0;
}

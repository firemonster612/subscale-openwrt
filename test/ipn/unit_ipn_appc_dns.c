/* Routes learned from DNS replies under an app connector's configured policy. */
#define _POSIX_C_SOURCE 200809L
#include "../netmap/netmap_fixture.h"
#include "../prefs/routes_fixture.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include <time.h>

static void configure(const char *domain)
{
    static struct netmap nm;
    static uint8_t arena[4096];
    char json[256];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"CapMap\":{\"tailscale.com/app-connectors\":"
        "[{\"connectors\":[\"*\"],\"domains\":[\"%s\"]}]}}}",
        domain);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    CHECK(!ipn_init("mem:", -1, NULL));
    static const struct ipn_prefs prefs = {.app_connector.advertise = 1};
    const uint8_t mask[IPF_COUNT] = {[IPF_APP_CONNECTOR_ADVERTISE] = 1};
    CHECK(!ipn_edit_prefs(&prefs, mask));
    ipn_appc_reconfig(&nm);
    CHECK(ipn_appc_offering());
}

static uint8_t *record(uint8_t *p, const char *owner, unsigned type, const void *data, size_t len)
{
    size_t n = strlen(owner) + 1;
    memcpy(p, owner, n);
    p += n;
    put_be16(p, (uint16_t)type);
    put_be16(p + 2, DNSMSG_CLASS_INET);
    put_be32(p + 4, 60);
    put_be16(p + 8, (uint16_t)len);
    memcpy(p + 10, data, len);
    return p + 10 + len;
}

static void truncated_authority(void)
{
    configure("a.test");
    uint8_t reply[64] = {[2] = 0x80, [7] = 1, [9] = 1};
    const uint8_t ip[] = {192, 0, 2, 1};
    size_t len =
        (size_t)(record(reply + DNSMSG_HEADER, "\1a\4test", DNSMSG_TYPE_A, ip, sizeof ip) - reply);
    ipn_appc_observe(reply, len);
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "null");
    reply[9] = 0;
    ipn_appc_observe(reply, len);
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "[\"192.0.2.1/32\"]");
}

static uint8_t *chain(uint8_t *p, unsigned aliases, char last[4])
{
    memcpy(last, "\2aa", 4);
    for (unsigned i = 1; i <= aliases; i++) {
        const char next[4] = {2, (char)('a' + i / 26), (char)('a' + i % 26), 0};
        p = record(p, last, DNSMSG_TYPE_CNAME, next, sizeof next);
        memcpy(last, next, sizeof next);
    }
    return p;
}

static void many_cnames(void)
{
    const uint8_t ip[] = {192, 0, 2, 1};
    uint8_t reply[4096] = {[2] = 0x80, [7] = 130};
    char owner[4];
    uint8_t *end = chain(reply + DNSMSG_HEADER, 129, owner);
    configure(owner + 1);
    end = record(end, owner, DNSMSG_TYPE_A, ip, sizeof ip);
    ipn_appc_observe(reply, (size_t)(end - reply));
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "[\"192.0.2.1/32\"]");
}

static uint64_t thread_ns(void)
{
    struct timespec ts;
    CHECK(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts));
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void many_addresses_at_one_owner(void)
{
    enum {
        ALIASES = 128,
        ADDRESSES = 1000,
        BUDGET_NS = 15000000
    };
    static uint8_t reply[DNSMSG_HEADER + 18 * (ALIASES + ADDRESSES)];
    const uint8_t ip[] = {192, 0, 2, 1};
    char owner[4];
    put_be16(reply + 2, DNSMSG_FLAG_QR);
    put_be16(reply + 6, ALIASES + ADDRESSES);
    uint8_t *end = chain(reply + DNSMSG_HEADER, ALIASES, owner);
    for (unsigned i = 0; i < ADDRESSES; i++)
        end = record(end, owner, DNSMSG_TYPE_A, ip, sizeof ip);
    configure("aa");
    uint64_t start = thread_ns();
    ipn_appc_observe(reply, (size_t)(end - reply));
    uint64_t elapsed = thread_ns() - start;
    if (elapsed >= BUDGET_NS)
        fd_printf(2, "DNS observation took %llu ns\n", (unsigned long long)elapsed);
    CHECK(elapsed < BUDGET_NS);
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "[\"192.0.2.1/32\"]");
}

static void wildcard_owner_is_matched_once(void)
{
    configure("*.example.test");
    uint8_t reply[256] = {[2] = 0x80, [7] = 4};
    static const char target[] = "\1a\7example\4test";
    uint8_t *end =
        record(reply + DNSMSG_HEADER, "\7outside\4test", DNSMSG_TYPE_CNAME, target, sizeof target);
    const uint8_t first[] = {192, 0, 2, 1}, second[] = {192, 0, 2, 2};
    end = record(end, target, DNSMSG_TYPE_A, first, sizeof first);
    end = record(end, "\5other\4test", DNSMSG_TYPE_A, first, sizeof first);
    end = record(end, "\1A\7EXAMPLE\4TEST", DNSMSG_TYPE_A, second, sizeof second);
    size_t len = (size_t)(end - reply);
    ipn_appc_observe(reply, len);
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "null");
    ipn_appc_observe(reply, len);
    CHECK_STR(routes_fixture_get(ipn_current_prefs()), "[\"192.0.2.1/32\",\"192.0.2.2/32\"]");
}

int main(void)
{
    CHECK(!loop_init());
    truncated_authority();
    many_cnames();
    many_addresses_at_one_owner();
    wildcard_owner_is_matched_once();
    ipn_appc_reset();
    return 0;
}

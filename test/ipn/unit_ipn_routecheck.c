/* Routecheck schedules matching requests together, cancels probes and refreshes on presence. */
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_routecheck.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_routecheck.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static struct netmap map;
static uint8_t arena[NETMAP_STORE_BYTES];
static struct loop_timer *timers[ROUTECHECK_PARALLEL + 1];
static uint64_t now;
static unsigned started, cancelled, snapshots;
static struct {
    void (*reply)(void *, const struct magic_addr *, uint64_t);
    void *ctx;
} probes[ROUTECHECK_PARALLEL];

const struct netmap *__wrap_ipn_netmap(void)
{
    return &map;
}
WRAP_STUB(ipn_netmap);

int __real_netmap_routecheck_snapshot(const struct netmap *, struct routecheck_snapshot *);
int __wrap_netmap_routecheck_snapshot(const struct netmap *m, struct routecheck_snapshot *out)
{
    snapshots++;
    return __real_netmap_routecheck_snapshot(m, out);
}
WRAP_STUB(netmap_routecheck_snapshot);

void __wrap_loop_timer_stop(struct loop_timer *timer)
{
    for (size_t i = 0; i < sizeof timers / sizeof *timers; i++)
        if (timers[i] == timer)
            timers[i] = NULL;
}
WRAP_STUB(loop_timer_stop);

void __wrap_loop_timer_set(struct loop_timer *timer, uint64_t delay)
{
    __wrap_loop_timer_stop(timer);
    for (size_t i = 0; i < sizeof timers / sizeof *timers; i++)
        if (!timers[i]) {
            timer->when = now + delay;
            timers[i] = timer;
            return;
        }
    CHECK(0);
}
WRAP_STUB(loop_timer_set);

static void advance(uint64_t to)
{
    for (;;) {
        struct loop_timer *next = NULL;
        for (size_t i = 0; i < sizeof timers / sizeof *timers; i++)
            if (timers[i] && timers[i]->when <= to && (!next || timers[i]->when < next->when))
                next = timers[i];
        if (!next)
            break;
        now = next->when;
        __wrap_loop_timer_stop(next);
        next->cb(next);
    }
    now = to;
}

int __wrap_engine_routecheck_ping(const struct netmap *m, const struct netaddr *ip,
                                  void (*reply)(void *, const struct magic_addr *, uint64_t),
                                  void *ctx)
{
    CHECK(m == &map && ip->family);
    for (size_t i = 0; i < ROUTECHECK_PARALLEL; i++)
        if (!probes[i].ctx) {
            probes[i].ctx = ctx;
            probes[i].reply = reply;
            started++;
            return 1;
        }
    CHECK(0);
    return 0;
}
WRAP_STUB(engine_routecheck_ping);

void __wrap_magic_ping_cancel(void *ctx)
{
    for (size_t i = 0; i < ROUTECHECK_PARALLEL; i++)
        if (probes[i].ctx == ctx) {
            probes[i].ctx = NULL;
            cancelled++;
            return;
        }
    CHECK(0);
}
WRAP_STUB(magic_ping_cancel);

static void answer(void)
{
    for (size_t i = 0; i < ROUTECHECK_PARALLEL; i++)
        if (probes[i].ctx) {
            void *ctx = probes[i].ctx;
            probes[i].ctx = NULL;
            probes[i].reply(ctx, NULL, 0);
        }
    advance(now);
}

struct request {
    struct ipn_routecheck_request probe;
    unsigned replies;
};

static void complete(struct ipn_routecheck_request *req, const char *err)
{
    CHECK(!err);
    container_of(req, struct request, probe)->replies++;
}

static void apply(const char *json, size_t len)
{
    CHECK_INT(netmap_feed(&map, (const uint8_t *)json, len), 0);
    CHECK_INT(netmap_end(&map), 1);
}

static void expect_report(const char *reachable)
{
    char buf[1024] = {0};
    struct json_w w;
    CHECK(ipn_routecheck_hold_report());
    json_w_init(&w, buf, sizeof buf - 1);
    ipn_routecheck_report(&w);
    ipn_routecheck_release_report();
    CHECK(!w.overflow);
    CHECK(strstr(buf, reachable));
}

static void cancel_and_timeout(void)
{
    struct request a = {.probe = {.timeout_ms = 30, .done = complete}};
    struct request b = a;
    struct request later = {.probe = {.timeout_ms = 50, .done = complete}};
    ipn_routecheck_refresh(&a.probe);
    advance(now);
    ipn_routecheck_refresh(&b.probe);
    ipn_routecheck_refresh(&later.probe);
    advance(now);
    CHECK_INT(started, 2);
    CHECK_INT(snapshots, 1);
    ipn_routecheck_cancel(&a.probe);
    CHECK_INT(cancelled, 0);
    advance(now + 30);
    CHECK_INT(a.replies, 0);
    CHECK_INT(b.replies, 1);
    CHECK_INT(later.replies, 0);
    CHECK_INT(cancelled, 2);
    CHECK_INT(started, 4);
    expect_report("\"reachable\":null");
    ipn_routecheck_cancel(&later.probe);
    CHECK_INT(cancelled, 4);
    CHECK_INT(later.replies, 0);
}

static void online_change(void)
{
    const char enable[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"],"
                          "\"CapMap\":{\"client-side-reachability\":[],"
                          "\"client-side-reachability-routecheck\":[]}}}";
    apply(enable, sizeof enable - 1);
    ipn_routecheck_netmap(&map);
    const unsigned before = started;
    advance(now);
    CHECK_INT(started, before + 2);
    advance(now + ROUTECHECK_TIMEOUT_MS);
    CHECK(!ipn_routecheck_reachable(2));
    const char online[] = "{\"OnlineChange\":{\"2\":true}}";
    apply(online, sizeof online - 1);
    ipn_routecheck_netmap(&map);
    advance(now);
    CHECK_INT(started, before + 4);
    struct request manual = {.probe = {.timeout_ms = ROUTECHECK_TIMEOUT_MS, .done = complete}};
    ipn_routecheck_refresh(&manual.probe);
    advance(now);
    CHECK_INT(started, before + 4);
    answer();
    CHECK_INT(manual.replies, 1);
    CHECK(ipn_routecheck_reachable(2) && ipn_routecheck_reachable(3));
    expect_report("\"reachable\":[{\"id\":2,\"name\":\"router2\",\"addr\":\"100.64.0.2\","
                  "\"routes\":[\"192.0.2.0/24\"]},{\"id\":3,");
}

enum {
    STRESS_ROUTERS = 300,
    STRESS_PREFIXES = 40,
    STRESS_REQUESTS = 8
};

static void stress_peer(struct json_w *w, unsigned i)
{
    char addr[64];
    fmt(addr, sizeof addr, "fd00::%x/128", i);
    json_obj(w);
    json_key_u64(w, "ID", i);
    json_key(w, "Addresses");
    json_arr(w);
    json_str(w, addr, strlen(addr));
    json_arr_end(w);
    json_key(w, "AllowedIPs");
    json_arr(w);
    for (unsigned j = 0; j < STRESS_PREFIXES; j++) {
        fmt(addr, sizeof addr, "2001:db8:abcd:ef12:3456:789a:bcde:%x/128", j + 0x1000);
        json_str(w, addr, strlen(addr));
    }
    json_arr_end(w);
    json_obj_end(w);
}

static void stress_coalescing(void)
{
    static char payload[600 * 1024];
    const char header[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"fd00::1/128\"]},\"Peers\":";
    memcpy(payload, header, sizeof header - 1);
    struct json_w w;
    json_w_init(&w, payload + sizeof header - 1, sizeof payload - sizeof header);
    json_arr(&w);
    for (unsigned i = 2; i < STRESS_ROUTERS + 2; i++)
        stress_peer(&w, i);
    json_arr_end(&w);
    CHECK(!w.overflow);
    const size_t n = sizeof header - 1 + w.len;
    payload[n] = '}';
    netmap_init(&map, arena, sizeof arena);
    apply(payload, n + 1);

    struct request req[STRESS_REQUESTS] = {0};
    const unsigned before = started, prior_snapshots = snapshots;
    for (size_t i = 0; i < STRESS_REQUESTS; i++) {
        req[i].probe = (struct ipn_routecheck_request){.timeout_ms = 100, .done = complete};
        ipn_routecheck_refresh(&req[i].probe);
        advance(now);
    }
    CHECK_INT(started, before + ROUTECHECK_PARALLEL);
    CHECK_INT(snapshots, prior_snapshots + 1);
    for (unsigned i = 0; i < STRESS_ROUTERS / ROUTECHECK_PARALLEL; i++)
        answer();
    CHECK_INT(started, before + STRESS_ROUTERS);
    for (size_t i = 0; i < STRESS_REQUESTS; i++)
        CHECK_INT(req[i].replies, 1);

    CHECK(ipn_routecheck_hold_report());
    struct json_window window = {0};
    json_w_window(&w, &window);
    ipn_routecheck_report(&w);
    CHECK(window.total > 500 * 1024);
    struct request queued = {.probe = {.timeout_ms = 0, .done = complete}};
    ipn_routecheck_refresh(&queued.probe);
    advance(now);
    CHECK_INT(queued.replies, 0);
    ipn_routecheck_release_report();
    advance(now);
    CHECK_INT(queued.replies, 1);
    expect_report("\"reachable\":null");
}

int main(void)
{
    const char peers[] =
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]},\"Peers\":["
        "{\"ID\":2,\"Name\":\"router2\",\"Addresses\":[\"100.64.0.2/32\"],\"Online\":false,"
        "\"AllowedIPs\":[\"192.0.2.0/24\"]},"
        "{\"ID\":3,\"Name\":\"router3\",\"Addresses\":[\"100.64.0.3/32\"],"
        "\"Hostinfo\":{\"Location\":{\"Priority\":50}},"
        "\"AllowedIPs\":[\"192.0.2.0/24\"]}]}";
    netmap_init(&map, arena, sizeof arena);
    apply(peers, sizeof peers - 1);
    ipn_routecheck_init();
    cancel_and_timeout();
    online_change();
    ipn_routecheck_reset();
    stress_coalescing();
    ipn_routecheck_shutdown();
}

/* A router exchanging traffic round-robin with more peers than it has sessions
 * for, and with fewer. Every remote is a real WireGuard device and the network
 * has no delay, so each handshake, eviction and drop comes from the router's
 * session pool, not from loss. */
#include "wg_pair.h"
#include <stdio.h>

#define FLEET_MAX (WG_MAX_SESSIONS + 44)
#define FLEET_OUTBOX 64

static struct wg router;
static struct wg_peer router_peers[FLEET_MAX];
static struct wg_pair_node remotes[FLEET_MAX];
static struct {
    uint8_t wire[FLEET_OUTBOX][WG_PACKET_SIZE];
    size_t sizes[FLEET_OUTBOX], peer[FLEET_OUTBOX], n;
    uint64_t wall;
    unsigned delivered;
} out;
struct fleet_count {
    unsigned handshakes, sent, delivered, refused, evictions, busy_evictions;
};

static void router_output(void *ctx, struct wg_peer *p, const uint8_t *buf, size_t n)
{
    (void)ctx;
    CHECK(out.n < FLEET_OUTBOX && n <= WG_PACKET_SIZE);
    memcpy(out.wire[out.n], buf, n);
    out.sizes[out.n] = n;
    out.peer[out.n++] = (size_t)(p - router_peers);
}
static void router_deliver(void *ctx, struct wg_peer *p, uint8_t *buf, size_t n)
{
    (void)ctx;
    (void)p;
    (void)buf;
    (void)n;
    out.delivered++;
}
static void router_endpoint(void *ctx, struct wg_peer *p, const struct wg_endpoint *ep)
{
    (void)ctx;
    (void)p;
    (void)ep;
}
static void router_timestamp(void *ctx, uint8_t stamp[12])
{
    (void)ctx;
    memset(stamp, 0, 12);
    stamp[0] = 0x40;
    put_be32(stamp + 4, 100 + (uint32_t)(out.wall / 1000));
    put_be32(stamp + 8, (uint32_t)(out.wall++ % 1000) * 1000000);
}
static const struct wg_cb router_cb = {
    .output = router_output,
    .deliver = router_deliver,
    .endpoint = router_endpoint,
    .timestamp = router_timestamp,
    .endpoint_key = wg_pair_endpoint_key,
    .reply = wg_pair_reply,
};

static unsigned is_initiation(const uint8_t *buf, size_t n)
{
    return n == 148 && le32(buf) == 1;
}
/* Deliver everything in flight, both ways, until the network is quiet. */
static void pump_fleet(struct fleet_count *c, size_t peers)
{
    uint32_t ep = 123;
    for (int busy = 1; busy;) {
        busy = 0;
        for (size_t i = 0; i < out.n; i++) {
            c->handshakes += is_initiation(out.wire[i], out.sizes[i]);
            (void)wg_input(&remotes[out.peer[i]].wg, out.wire[i], out.sizes[i],
                           wg_pair_endpoint(&ep));
        }
        busy |= out.n != 0;
        out.n = 0;
        for (size_t i = 0; i < peers; i++) {
            struct wg_pair_node *r = remotes + i;
            while (r->head < r->tail) {
                size_t k = r->head++ % 16;
                c->handshakes += is_initiation(r->wire[k], r->sizes[k]);
                (void)wg_input(&router, r->wire[k], r->sizes[k], wg_pair_endpoint(&ep));
                busy = 1;
            }
        }
    }
}
static void fleet_setup(size_t peers)
{
    struct node_private priv = {{1}};
    wg_close(&router);
    memset(&out, 0, sizeof out);
    wg_init(&router, &priv, router_peers, peers, &router_cb, NULL);
    for (size_t i = 0; i < peers; i++) {
        struct wg_pair_node *r = remotes + i;
        wg_close(&r->wg);
        r->head = r->tail = r->delivered = 0;
        memset(&priv, 0, sizeof priv);
        put_le32(priv.b, 33 + 8 * (uint32_t)i);
        wg_init(&r->wg, &priv, r->peers, 2, &wg_pair_cb, r);
        CHECK(wg_add(&router, &r->wg.public_key) == router_peers + i);
        CHECK(wg_add(&r->wg, &router.public_key));
    }
}
static int router_send(size_t peer)
{
    uint8_t pkt[WG_PACKET_SIZE] = {0};
    pkt[16] = 0x45;
    put_be16(pkt + 18, 60);
    return wg_send(&router, router_peers + peer, pkt, 60, sizeof pkt);
}
/* Each turn, one peer sends to the router and the router answers. busy, when not
 * SIZE_MAX, also exchanges with that peer before every other peer's turn. */
static struct fleet_count fleet_run(size_t peers, uint64_t step, uint64_t ms, size_t busy)
{
    static uint8_t had[FLEET_MAX];
    struct fleet_count c = {0};
    fleet_setup(peers);
    memset(had, 0, sizeof had);
    uint64_t now = 1;
    for (size_t turn = 0; now < ms; turn++, now += step) {
        size_t order[2] = {turn % peers, busy}, i;
        for (size_t k = 0; k < 2 && (i = order[k]) != SIZE_MAX; k++) {
            struct wg_pair_node *r = remotes + i;
            wg_tick(&router, now);
            wg_tick(&r->wg, now);
            c.evictions += had[i] && !router_peers[i].session;
            c.busy_evictions += i == busy && had[i] && !router_peers[i].session;
            wg_pair_send_packet(r, 60);
            c.sent += 2;
            pump_fleet(&c, peers);
            c.refused += router_send(i) != 0;
            pump_fleet(&c, peers);
            had[i] = router_peers[i].session != 0;
        }
    }
    for (size_t i = 0; i < peers; i++)
        c.delivered += remotes[i].delivered;
    c.delivered += out.delivered;
    return c;
}
static void report(const char *what, size_t peers, uint64_t step, uint64_t ms,
                   const struct fleet_count *c)
{
    const struct wg_pressure *q = &router.pressure;
    printf("ok wg fleet %s: %zu peers, %u sessions, %ums turns for %us: %u of %u packets "
           "delivered, %u handshakes (%.1f/s), %u busy-peer evictions; counted %u evicted, "
           "%u refused, %u unknown\n",
           what, peers, (unsigned)WG_MAX_SESSIONS, (unsigned)step, (unsigned)(ms / 1000),
           c->delivered, c->sent, c->handshakes, c->handshakes * 1000.0 / (double)ms,
           c->busy_evictions, (unsigned)q->evicted, (unsigned)q->refused, (unsigned)q->unknown);
}
/* Within the limit: one handshake per peer and nothing lost. */
static void test_within_limit(void)
{
    size_t peers = WG_MAX_SESSIONS < 40 ? WG_MAX_SESSIONS : 40;
    uint64_t ms = 30000;
    struct fleet_count c = fleet_run(peers, 10, ms, SIZE_MAX);
    report("within limit", peers, 10, ms, &c);
    CHECK(c.handshakes == peers && c.delivered == c.sent && !c.refused && !c.evictions);
    CHECK(!router.pressure.evicted && !router.pressure.refused && !router.pressure.unknown);
}
/* Past the limit with every peer active within the busy window: the peers that
 * got sessions first keep them and lose nothing, and the rest are refused and
 * counted instead of evicting them. */
static void test_past_limit_busy(void)
{
    size_t peers = FLEET_MAX;
    uint64_t step = WG_SESSION_BUSY / 3 / peers + 1, ms = 3 * step * peers;
    struct fleet_count c = fleet_run(peers, step, ms, 0);
    report("past limit, all busy", peers, step, ms, &c);
    CHECK(!c.evictions && !router.pressure.evicted);
    for (size_t i = 0; i < peers; i++)
        CHECK((router_peers[i].session != 0) == (i < WG_MAX_SESSIONS));
    CHECK(c.refused && router.pressure.refused > c.refused);
    CHECK(c.delivered == c.sent - 2 * c.refused);
}
/* Past the limit with each peer idle longer than the busy window between its
 * turns: the least recently active session goes, the busy peer keeps its own,
 * and each session changes hands at most once per busy window. */
static void test_past_limit_idle(void)
{
    size_t peers = FLEET_MAX;
    uint64_t step = (WG_SESSION_BUSY + 1000) / peers + 1, ms = 3 * step * peers;
    struct fleet_count c = fleet_run(peers, step, ms, 0);
    report("past limit, idle turns", peers, step, ms, &c);
    const struct wg_pressure *q = &router.pressure;
    CHECK(!c.busy_evictions && router_peers[0].session);
    CHECK(c.evictions && q->evicted >= c.evictions);
    CHECK(q->evicted <= WG_MAX_SESSIONS * (ms / WG_SESSION_BUSY + 1));
    CHECK(c.delivered + q->unknown + 2 * c.refused >= c.sent); /* a refused turn loses both */
}
int main(void)
{
    test_within_limit();
    test_past_limit_busy();
    test_past_limit_idle();
    return 0;
}

/* WireGuard session budgets, least-recently-used eviction and send expiry. */
#include "base/fmt.h"
#include "wg_pair.h"

static void test_session_budget(void)
{
    static struct wg w;
    static struct wg_peer peers[WG_MAX_SESSIONS + 1];
    struct node_private priv = {{1}};
    struct node_public pub;
    uint8_t buf[WG_PACKET_SIZE] = {0};
    wg_pair_setup();
    wg_init(&w, &priv, peers, WG_MAX_SESSIONS + 1, &wg_pair_cb, &wg_pair_a);
    for (unsigned i = 0; i < WG_MAX_SESSIONS + 1; i++) {
        memset(&priv, 0, sizeof priv);
        put_le32(priv.b, 33 + 8 * i);
        crypto_x25519_base(pub.b, priv.b);
        struct wg_peer *p = wg_add(&w, &pub);
        CHECK(p);
        int ret = wg_send(&w, p, buf, 0, sizeof buf);
        CHECK(ret == (i < WG_MAX_SESSIONS ? 0 : -1));
        wg_pair_a.head = wg_pair_a.tail;
    }
    wg_tick(&w, WG_REKEY_TIMEOUT - 1);
    CHECK(wg_send(&w, peers + WG_MAX_SESSIONS, buf, 0, sizeof buf) == -1);
    CHECK(w.pressure.refused == 2 && !w.pressure.evicted);
    wg_remove(&w, peers);
    CHECK(wg_send(&w, peers + WG_MAX_SESSIONS, buf, 0, sizeof buf) == 0);
    wg_pair_a.head = wg_pair_a.tail;
}
static void router_transfer(struct wg_pair_node *from, struct wg *router)
{
    uint32_t ep = 123;
    while (from->head < from->tail) {
        size_t i = from->head++ % 16;
        (void)wg_input(router, from->wire[i], from->sizes[i], wg_pair_endpoint(&ep));
    }
}
static struct wg pool;
static struct wg_peer pool_peers[WG_MAX_SESSIONS + 1];
static struct wg_pair_node pool_remotes[WG_MAX_SESSIONS + 1];
static int router_send(unsigned peer)
{
    uint8_t packet[WG_PACKET_SIZE] = {0};
    int ret = wg_send(&pool, pool_peers + peer, packet, 0, sizeof packet);
    wg_pair_a.head = wg_pair_a.tail;
    return ret;
}
/* Fill the pool: remote i completes a handshake at time i + 1, and the pool's
 * answer leaves no passive keepalive owed. Remote WG_MAX_SESSIONS is configured
 * but has no session. */
static void fill_pool(void)
{
    struct node_private priv = {{1}};
    wg_pair_setup();
    wg_close(&pool);
    wg_init(&pool, &priv, pool_peers, WG_MAX_SESSIONS + 1, &wg_pair_cb, &wg_pair_a);
    for (unsigned i = 0; i <= WG_MAX_SESSIONS; i++) {
        struct wg_pair_node *r = pool_remotes + i;
        wg_close(&r->wg);
        r->head = r->tail = r->delivered = 0;
        memset(&priv, 0, sizeof priv);
        put_le32(priv.b, 33 + 8 * i);
        wg_init(&r->wg, &priv, r->peers, 2, &wg_pair_cb, r);
        CHECK(wg_add(&pool, &r->wg.public_key));
        CHECK(wg_add(&r->wg, &pool.public_key));
        if (i == WG_MAX_SESSIONS)
            break;
        wg_tick(&pool, i + 1);
        wg_tick(&r->wg, i + 1);
        wg_pair_send_packet(r, 60);
        router_transfer(r, &pool);
        wg_pair_transfer(&wg_pair_a, r);
        router_transfer(r, &pool);
        CHECK(pool_peers[i].session && wg_slot_used(pool_peers[i].session->current));
        CHECK(router_send(i) == 0);
        /* One handshake per millisecond; unit_wg_cookie covers the load that would start. */
        pool.load_count = 0;
    }
    CHECK(pool.sessions_used == WG_MAX_SESSIONS && wg_live_peers(&pool) == WG_MAX_SESSIONS);
}
/* Past the limit, a new peer takes the least recently active session, by send or
 * receive, once it has been idle for the busy window; while every session is
 * busy, the new peer is refused. Both are counted. */
static void test_session_lru(void)
{
    fill_pool();
    CHECK(router_send(WG_MAX_SESSIONS) == -1 && pool.pressure.refused == 1);
    uint64_t t = WG_MAX_SESSIONS + WG_SESSION_BUSY;
    wg_tick(&pool, t);
    wg_tick(&pool_remotes[0].wg, t);
    wg_pair_send_packet(pool_remotes, 60);
    router_transfer(pool_remotes, &pool);
    CHECK(router_send(1) == 0);
    struct wg_session *victim = pool_peers[2].session;
    uint32_t old = wg_slot_key(victim, victim->current)->local;
    CHECK(router_send(WG_MAX_SESSIONS) == 0 && pool.pressure.evicted == 1);
    CHECK(pool_peers[0].session && pool_peers[1].session && !pool_peers[2].session);
    CHECK(pool_peers[WG_MAX_SESSIONS].session == victim && !wg_lookup_index(&pool, old));
    uint8_t zero[sizeof victim->keys] = {0};
    CHECK(!memcmp(victim->keys, zero, sizeof zero));
    CHECK(wg_live_peers(&pool) == WG_MAX_SESSIONS - 1);
    /* Refresh every session, the new peer's handshake in flight included: all busy. */
    for (unsigned i = 0; i < WG_MAX_SESSIONS; i++)
        if (i != 2)
            CHECK(router_send(i) == 0);
    CHECK(router_send(2) == -1 && pool.pressure.refused == 2 && !pool_peers[2].session);
    /* A busy window later the first one refreshed goes. */
    wg_tick(&pool, t + WG_SESSION_BUSY);
    wg_pair_a.head = wg_pair_a.tail;
    CHECK(router_send(2) == 0 && !pool_peers[0].session && pool.pressure.evicted == 2);
}
/* An evicted session leaves its peer's counters, as wireguard-go, which has no session pool,
 * still holds the peer: until its keys would have been erased, and across a new session. */
static void test_eviction_keeps_counters(void)
{
    fill_pool();
    struct wg_peer *p = pool_peers + 2;
    struct wg_io_stats before, after;
    wg_peer_sent(p, 100);
    CHECK(wg_peer_io(p, 3, &before) && before.rx && before.tx == 100 && before.handshake == 3);
    uint64_t t = WG_MAX_SESSIONS + WG_SESSION_BUSY;
    wg_tick(&pool, t);
    for (unsigned i = 0; i < 2; i++)
        CHECK(router_send(i) == 0);
    CHECK(router_send(WG_MAX_SESSIONS) == 0 && !p->session && pool.pressure.evicted == 1);
    CHECK(wg_peer_io(p, t, &after) && !memcmp(&before, &after, sizeof after));
    /* It is gone once its keys would have been erased. */
    CHECK(wg_peer_io(p, 3 + WG_KEY_ERASE_AFTER - 1, &after) && after.rx == before.rx);
    CHECK(!wg_peer_io(p, 3 + WG_KEY_ERASE_AFTER, &after) && !after.rx && !after.tx);
    /* Back in the pool before then, the counters carry on. */
    wg_tick(&pool, t + WG_SESSION_BUSY);
    CHECK(router_send(2) == 0 && p->session);
    CHECK(wg_peer_io(p, t + WG_SESSION_BUSY, &after) && !memcmp(&before, &after, sizeof after));
}
static void test_staging_budget(void)
{
    static struct wg router;
    static struct wg_peer peers[3];
    static struct wg_pair_node remotes[3];
    struct node_private priv = {{1}};
    uint8_t packet[WG_PACKET_SIZE] = {0}, initiations[3][148];
    wg_pair_setup();
    wg_init(&router, &priv, peers, 3, &wg_pair_cb, &wg_pair_a);
    for (unsigned i = 0; i < 3; i++) {
        struct wg_pair_node *r = remotes + i;
        memset(r, 0, sizeof *r);
        memset(&priv, 0, sizeof priv);
        put_le32(priv.b, 33 + 8 * i);
        wg_init(&r->wg, &priv, r->peers, 2, &wg_pair_cb, r);
        CHECK(wg_add(&router, &r->wg.public_key));
        CHECK(wg_add(&r->wg, &router.public_key));
    }
    packet[16] = 0x45;
    for (unsigned peer = 0; peer < 3; peer++) {
        unsigned count = peer == 0 ? 9 : peer == 1 ? 8 : 2;
        for (unsigned i = 0; i < count; i++) {
            size_t n = (peer == 0 ? 60 : peer == 1 ? 100 : 200) + i;
            put_be16(packet + 18, (uint16_t)n);
            CHECK(wg_send(&router, peers + peer, packet, n, sizeof packet) == 0);
        }
    }
    CHECK(wg_pair_a.tail - wg_pair_a.head == 3);
    for (unsigned i = 0; i < 3; i++)
        memcpy(initiations[i], wg_pair_a.wire[wg_pair_a.head++ % 16], 148);
    for (unsigned i = 0; i < 3; i++) {
        struct wg_pair_node *r = remotes + i;
        CHECK(wg_pair_feed(r, initiations[i], 148) == 0);
        router_transfer(r, &router);
        wg_pair_transfer(&wg_pair_a, r);
        router_transfer(r, &router);
        unsigned count = i == 2 ? 2 : 7;
        CHECK(r->delivered == count);
        for (unsigned j = 0; j < count; j++)
            CHECK(r->delivered_lengths[j] == (i == 0 ? 62 : i == 1 ? 101 : 200) + j);
    }
    /* wg_close leaves no key, session, plaintext or peer, and a reusable device. */
    for (unsigned peer = 0; peer < 3; peer++)
        CHECK(wg_send(&router, peers + peer, packet, 60, sizeof packet) == 0);
    wg_close(&router);
    static const uint8_t zero[sizeof router.sessions];
    CHECK(!memcmp(&router, zero, offsetof(struct wg, sessions)) &&
          !memcmp(router.sessions, zero, sizeof router.sessions));
    CHECK(!memcmp(peers, zero, sizeof peers));
    for (unsigned i = 0; i < WG_STAGED_PACKETS; i++)
        CHECK(!memcmp(router.staged[i].packet, zero, WG_PACKET_SIZE));
    wg_init(&router, &priv, peers, 3, &wg_pair_cb, &wg_pair_a);
    CHECK(wg_add(&router, &remotes[0].wg.public_key));
    CHECK(wg_send(&router, peers, packet, 60, sizeof packet) == 0 && router.staged_used == 1);
}
/* A restart with the same key (a profile switch and back) keeps receive keys, as
 * wireguard-go's SetPrivateKey does: the peer's next packet still decrypts, and
 * our reply starts a fresh handshake instead of waiting out the peer's rekey timer. */
static void test_expire_sending(void)
{
    wg_pair_handshake();
    wg_expire_sending(&wg_pair_b.wg);
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    CHECK(wg_pair_b.delivered == 2);
    wg_pair_send_packet(&wg_pair_b, 60);
    CHECK(wg_pair_b.tail == wg_pair_b.head + 1 && le32(wg_pair_b.wire[wg_pair_b.head % 16]) == 1);
    wg_pair_pump();
    CHECK(wg_pair_a.delivered == 2 && wg_pair_a.plaintext_len == 60);
}
int main(void)
{
    test_expire_sending();
    test_session_lru();
    test_eviction_keeps_counters();
    test_session_budget();
    test_staging_budget();
    return 0;
}

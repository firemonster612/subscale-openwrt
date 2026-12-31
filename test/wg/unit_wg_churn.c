/* Fixed-seed churn on a router at session capacity with real WireGuard remotes.
 * Check pool and index invariants and attribute packets to the sender. */
#include "wg_pair.h"
#include <stdlib.h>
#define REMOTES (WG_MAX_SESSIONS + 4)
#define OUTBOX 256
static struct wg router;
static struct wg_peer rpeers[REMOTES];
static struct wg_pair_node rem[REMOTES];
static uint32_t eps[REMOTES];
static struct {
    uint8_t wire[OUTBOX][WG_PACKET_SIZE];
    size_t len[OUTBOX], peer[OUTBOX], n;
} ob;
static uint64_t now, rwall;
static unsigned delivered;
static int remote_of(const struct wg_peer *p)
{
    for (int i = 0; i < REMOTES; i++)
        if (key_node_equal(&p->public_key, &rem[i].wg.public_key))
            return i;
    return -1;
}
static void r_out(void *c, struct wg_peer *p, const uint8_t *b, size_t n)
{
    (void)c;
    CHECK(ob.n < OUTBOX && n <= WG_PACKET_SIZE);
    memcpy(ob.wire[ob.n], b, n);
    ob.len[ob.n] = n;
    int remote = remote_of(p);
    CHECK(remote >= 0);
    ob.peer[ob.n++] = (size_t)remote;
}
static void r_deliver(void *c, struct wg_peer *p, uint8_t *b, size_t n)
{
    (void)c;
    CHECK(n >= 16 && remote_of(p) == (int)be32(b + 12));
    delivered++;
}
static void r_ep(void *c, struct wg_peer *p, const struct wg_endpoint *ep)
{
    (void)c;
    CHECK(ep && remote_of(p) == (int)*(const uint32_t *)ep);
}
static void r_ts(void *c, uint8_t out[12])
{
    (void)c;
    memset(out, 0, 12);
    out[0] = 0x40;
    put_be32(out + 4, 100 + (uint32_t)(rwall / 1000));
    put_be32(out + 8, (uint32_t)(rwall++ % 1000) * 1000000);
}
static void r_reply(void *c, const struct wg_endpoint *ep, const uint8_t *b, size_t n)
{
    (void)c;
    (void)ep;
    (void)b;
    (void)n;
}
static const struct wg_cb rcb = {
    .output = r_out,
    .deliver = r_deliver,
    .endpoint = r_ep,
    .timestamp = r_ts,
    .endpoint_key = wg_pair_endpoint_key,
    .reply = r_reply,
};
static int keys_of(const struct wg_session *s)
{
    return s->keys[0].valid || s->keys[1].valid || s->keys[2].valid;
}
static void check(void)
{
    struct wg *w = &router;
    unsigned live = 0, used = 0, staged = 0;
    for (unsigned i = 0; i < w->sessions_used; i++) {
        struct wg_session *s = w->sessions + i;
        if (!s->peer) {
            CHECK(!s->staged);
            continue;
        }
        CHECK(s->peer >= rpeers && s->peer < rpeers + REMOTES && s->peer->used);
        CHECK(s->peer->session == s);
        live += keys_of(s);
        staged += s->staged;
        if (s->handshake_index)
            CHECK(s->handshake_index % WG_MAX_SESSIONS == i);
        for (int k = 0; k < 3; k++)
            if (s->keys[k].valid)
                CHECK(s->keys[k].local % WG_MAX_SESSIONS == i);
    }
    for (unsigned i = 0; i < w->peers_used; i++) {
        struct wg_peer *p = rpeers + i;
        if (!p->used) {
            CHECK(!p->session);
            continue;
        }
        used++;
        if (p->session)
            CHECK(p->session->peer == p);
        CHECK(wg_lookup(w, &p->public_key) == p);
    }
    unsigned inchains = 0;
    for (unsigned c = 0; c < WG_PEER_CHAINS; c++)
        for (struct wg_peer_slot s = w->peer_chains[c]; wg_peer_slot_used(s);
             s = wg_peer_at(w, s)->next) {
            CHECK(s.one_based <= w->peers_used);
            CHECK(wg_peer_at(w, s)->used);
            inchains++;
            CHECK(inchains <= used);
        }
    CHECK(inchains == used);
    unsigned freen = 0;
    for (struct wg_peer_slot s = w->peer_free; wg_peer_slot_used(s); s = wg_peer_at(w, s)->next) {
        CHECK(s.one_based <= w->peers_used);
        CHECK(!wg_peer_at(w, s)->used);
        freen++;
        CHECK(freen <= REMOTES);
    }
    CHECK(freen + used == w->peers_used);
    unsigned staged_free = 0;
    for (struct wg_slot q = w->staged_free; wg_slot_used(q); q = w->staged[wg_slot_index(q)].next) {
        CHECK(wg_slot_index(q) < w->staged_used);
        CHECK(++staged_free <= w->staged_used);
    }
    CHECK(staged_free + staged == w->staged_used);
    CHECK(live == w->live);
}
static uint8_t pbuf[OUTBOX][WG_PACKET_SIZE];
static size_t plen[OUTBOX], pwho[OUTBOX];
static void route(void)
{
    for (int round = 0; round < 8; round++) {
        int moved = 0;
        size_t n = ob.n;
        memcpy(pbuf, ob.wire, n * sizeof pbuf[0]);
        memcpy(plen, ob.len, n * sizeof plen[0]);
        memcpy(pwho, ob.peer, n * sizeof pwho[0]);
        ob.n = 0;
        for (size_t i = 0; i < n; i++) {
            struct wg_pair_node *x = rem + pwho[i];
            wg_tick(&x->wg, now);
            (void)wg_input(&x->wg, pbuf[i], plen[i], wg_pair_endpoint(&eps[pwho[i]]));
            moved = 1;
        }
        for (int r = 0; r < REMOTES; r++)
            while (rem[r].head < rem[r].tail) {
                size_t k = rem[r].head++ % 16;
                wg_tick(&router, now);
                /* Remotes handshake in bursts of hundreds per millisecond, and their
                 * cookie replies are not routed: keep the router out of the load
                 * state, which unit_wg_cookie covers. */
                router.load_count = 0;
                (void)wg_input(&router, rem[r].wire[k], rem[r].sizes[k], wg_pair_endpoint(&eps[r]));
                check();
                moved = 1;
            }
        if (!moved)
            break;
    }
}
static void ip_packet(uint8_t *buf, int src)
{
    memset(buf, 0, 16 + 64);
    uint8_t *ip = buf + 16;
    ip[0] = 0x45;
    ip[3] = 40;
    put_be32(ip + 12, (uint32_t)src);
}
static void setup_fleet(void)
{
    struct node_private rk = {{0, 0, 1}};
    wg_init(&router, &rk, rpeers, REMOTES, &rcb, 0);
    for (int i = 0; i < REMOTES; i++) {
        struct node_private k = {{0}};
        put_le32(k.b, 8 * (uint32_t)(i + 1));
        eps[i] = (uint32_t)i;
        wg_init(&rem[i].wg, &k, rem[i].peers, 2, &wg_pair_cb, &rem[i]);
        CHECK(wg_add(&rem[i].wg, &router.public_key));
        CHECK(wg_add(&router, &rem[i].wg.public_key));
    }
    now = 1000;
    for (int i = 0; i < REMOTES; i++) {
        wg_tick(&router, now);
        wg_tick(&rem[i].wg, now);
        uint8_t buf[WG_PACKET_SIZE];
        ip_packet(buf, i);
        (void)wg_send(&rem[i].wg, rem[i].peers, buf, 40, sizeof buf);
        route();
    }
    CHECK(router.live == WG_MAX_SESSIONS && router.pressure.refused);
}

int main(void)
{
    srand(1);
    setup_fleet();
    for (unsigned step = 0; step < 600; step++) {
        int op = rand() % 100, i = rand() % REMOTES;
        uint8_t buf[WG_PACKET_SIZE];
        wg_tick(&router, now);
        if (op < 35) {
            struct wg_peer *p = wg_lookup(&router, &rem[i].wg.public_key);
            ip_packet(buf, REMOTES);
            if (p)
                (void)wg_send(&router, p, buf, 40, sizeof buf);
        } else if (op < 75) {
            wg_tick(&rem[i].wg, now);
            ip_packet(buf, i);
            (void)wg_send(&rem[i].wg, rem[i].peers, buf, 40, sizeof buf);
        } else if (op < 80) {
            struct wg_peer *p = wg_lookup(&router, &rem[i].wg.public_key);
            if (p)
                wg_remove(&router, p);
            else
                CHECK(wg_add(&router, &rem[i].wg.public_key));
        } else if (op < 82) {
            wg_expire_sending(&router);
        } else {
            now += (uint64_t)(rand() % (op < 95 ? 3000 : 40000));
            wg_tick(&router, now);
            for (int r = 0; r < REMOTES; r++)
                wg_tick(&rem[r].wg, now);
        }
        check();
        route();
        check();
    }
    CHECK(delivered > WG_MAX_SESSIONS && router.pressure.evicted);
    return 0;
}

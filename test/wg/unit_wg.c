/* Exercise the WireGuard byte interface with a deterministic clock: handshake,
 * transport, replay, queueing, counters and timers. */
#include "base/feature.h"
#include "base/fmt.h"
#include "metrics/metrics.h"
#include "wg_pair.h"

static void test_replay(void)
{
    wg_pair_handshake();
    uint8_t first[WG_PACKET_SIZE], last[WG_PACKET_SIZE], bad[WG_PACKET_SIZE];
    size_t n = wg_pair_capture(first, 60);
    memcpy(bad, first, n);
    bad[15] ^= 0x40;
    bad[n - 1] ^= 1;
    unsigned delivered = wg_pair_b.delivered, roamed = wg_pair_b.roamed;
    CHECK(wg_pair_feed(&wg_pair_b, bad, n) == -1 && wg_pair_b.roamed == roamed);
    CHECK(wg_pair_feed(&wg_pair_b, first, n) == 0 && wg_pair_b.delivered == delivered + 1);
    CHECK(wg_pair_feed(&wg_pair_b, first, n) == -1 && wg_pair_b.delivered == delivered + 1);
    CHECK(wg_pair_b.roamed == roamed + 1);
    n = wg_pair_capture(first, 60);
    /* At distance 2047 the old packet still fits; 2048 is too old. */
    for (unsigned i = 0; i < 2047; i++)
        wg_pair_capture(last, 60);
    CHECK(wg_pair_feed(&wg_pair_b, last, n) == 0);
    CHECK(wg_pair_feed(&wg_pair_b, first, n) == 0);
    n = wg_pair_capture(first, 60);
    for (unsigned i = 0; i < 2048; i++)
        wg_pair_capture(last, 60);
    CHECK(wg_pair_feed(&wg_pair_b, last, n) == 0);
    CHECK(wg_pair_feed(&wg_pair_b, first, n) == -1);
    /* Large authenticated jumps clear all ring positions, without looping
     * over the gap, and counter zero is usable in the fresh keypair. */
    struct wg_session *s = wg_pair_a.peers[0].session;
    wg_slot_key(s, s->current)->counter = UINT64_C(1) << 40;
    n = wg_pair_capture(last, 60);
    CHECK(wg_pair_feed(&wg_pair_b, last, n) == 0);
    CHECK(wg_pair_feed(&wg_pair_b, last, n) == -1);
    if (UTS_HAS_CLIENTMETRICS) {
        static char scrape[32768];
        CHECK(metrics_client(scrape, sizeof scrape) < sizeof scrape);
        CHECK(strstr(scrape, "\nwireguard_message_transport_rx_dropped_replay 3\n"));
    }
}
static void test_rekey_time(void)
{
    wg_pair_handshake();
    struct wg_session *s = wg_pair_a.peers[0].session;
    uint32_t old = wg_slot_key(s, s->current)->local;
    /* Send the overdue keepalive first so the responder's no-reply timer
     * cannot become the reason for rekeying in this test. */
    wg_tick(&wg_pair_a.wg, 120000);
    wg_pair_pump();
    wg_tick(&wg_pair_b.wg, 120000);
    wg_pair_pump();
    wg_pair_send_packet(&wg_pair_a, 60);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1);
    wg_pair_pump();
    CHECK(wg_slot_key(s, s->current)->local == old);
    wg_tick(&wg_pair_a.wg, 120001);
    wg_tick(&wg_pair_b.wg, 120001);
    wg_pair_send_packet(&wg_pair_a, 60);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 2);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    struct wg_session *remote = wg_pair_b.peers[0].session;
    CHECK(wg_slot_used(remote->next) && wg_slot_used(remote->current));
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    CHECK(wg_slot_used(remote->next));
    CHECK(wg_slot_key(s, s->current)->local != old && wg_slot_used(s->previous));
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    CHECK(!wg_slot_used(remote->next) && wg_slot_used(remote->previous));
}
static void test_queue_and_peers(void)
{
    wg_pair_setup();
    CHECK(wg_lookup(&wg_pair_a.wg, &wg_pair_b.wg.public_key) == wg_pair_a.peers);
    CHECK(wg_add(&wg_pair_a.wg, &wg_pair_b.wg.public_key) == wg_pair_a.peers);
    struct node_public zero = {{0}};
    CHECK(!wg_add(&wg_pair_a.wg, &zero));
    CHECK(!wg_add(&wg_pair_a.wg, &wg_pair_a.wg.public_key));
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_send_packet(&wg_pair_a, 100);
    wg_pair_send_packet(&wg_pair_a, 1280);
    CHECK(wg_pair_a.tail == 1);
    wg_pair_pump();
    CHECK(wg_pair_b.delivered == 3 && wg_pair_b.plaintext_len == 1280);
    CHECK(wg_pair_b.delivered_lengths[0] == 60 && wg_pair_b.delivered_lengths[1] == 100 &&
          wg_pair_b.delivered_lengths[2] == 1280);
    struct wg_session *s = wg_pair_a.peers[0].session;
    uint32_t index = wg_slot_key(s, s->current)->local;
    CHECK(wg_lookup_index(&wg_pair_a.wg, index) == wg_pair_a.peers);
    wg_remove(&wg_pair_a.wg, wg_pair_a.peers);
    CHECK(!wg_lookup(&wg_pair_a.wg, &wg_pair_b.wg.public_key) &&
          !wg_lookup_index(&wg_pair_a.wg, index));
    CHECK(!s->peer && !wg_pair_a.peers[0].used);
}
static void test_timers(void)
{
    wg_pair_handshake();
    /* Data received schedules a keepalive; any authenticated send cancels it. */
    struct wg_session *s = wg_pair_a.peers[0].session;
    CHECK(s->keepalive == 10000);
    wg_tick(&wg_pair_a.wg, 9999);
    CHECK(wg_pair_a.head == wg_pair_a.tail);
    wg_tick(&wg_pair_a.wg, 10000);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1);
    CHECK(wg_pair_a.sizes[wg_pair_a.head % 16] == 32);
    wg_pair_pump();
    /* Sending traffic after 120 seconds rekeys the initiator and rotates both
     * sides; retain an old record to verify the previous receive key. */
    uint8_t old[WG_PACKET_SIZE];
    size_t n = wg_pair_capture(old, 60);
    uint32_t previous = wg_slot_key(s, s->current)->local;
    wg_tick(&wg_pair_a.wg, 120001);
    wg_tick(&wg_pair_b.wg, 120001);
    /* Tick can also trigger the 15-second no-reply handshake timer. */
    if (wg_pair_a.head == wg_pair_a.tail)
        wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_pump();
    CHECK(wg_slot_key(s, s->current)->local != previous && wg_slot_used(s->previous));
    CHECK(wg_lookup_index(&wg_pair_a.wg, previous) == wg_pair_a.peers);
    CHECK(wg_pair_feed(&wg_pair_b, old, n) == 0);
    wg_tick(&wg_pair_b.wg, WG_REJECT_AFTER_TIME);
    CHECK(wg_pair_feed(&wg_pair_b, old, n) == -1);
    /* A quiet session's residue disappears after three reject intervals. */
    wg_tick(&wg_pair_a.wg, 120001 + 3 * WG_REJECT_AFTER_TIME);
    CHECK(!wg_pair_a.peers[0].session);
    CHECK(wg_next_deadline(&wg_pair_a.wg) == UINT64_MAX);
    /* Bound retries, discard the one staged packet, and stop retransmitting. */
    wg_pair_setup();
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_a.head = wg_pair_a.tail;
    unsigned retries = 0;
    while (wg_pair_a.peers[0].session->retry) {
        uint64_t next = wg_pair_a.peers[0].session->retry;
        wg_tick(&wg_pair_a.wg, next);
        retries++;
        if (wg_pair_a.head < wg_pair_a.tail) {
            CHECK(le32(wg_pair_a.wire[wg_pair_a.head % 16]) == 1);
            wg_pair_a.head = wg_pair_a.tail;
        }
        CHECK(retries <= 20);
    }
    CHECK(retries == 20 && !wg_pair_a.peers[0].session->staged);
    CHECK(wg_next_deadline(&wg_pair_a.wg) != UINT64_MAX);
    wg_tick(&wg_pair_a.wg, wg_next_deadline(&wg_pair_a.wg));
    CHECK(!wg_pair_a.peers[0].session);
}
/* tick skips its scan until the deadline it cached; a timer armed later and
 * earlier than that deadline must still fire on time. */
static void test_armed_after_scan(void)
{
    wg_pair_handshake();
    wg_tick(&wg_pair_a.wg, 10000);
    wg_pair_pump();
    CHECK(wg_pair_exact_deadline(&wg_pair_a.wg) > 30000);
    wg_tick(&wg_pair_b.wg, 20000);
    wg_pair_send_packet(&wg_pair_b, 60);
    wg_tick(&wg_pair_a.wg, 20000);
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    CHECK(wg_next_deadline(&wg_pair_a.wg) <= 30000);
    wg_tick(&wg_pair_a.wg, 29999);
    CHECK(wg_pair_a.head == wg_pair_a.tail);
    wg_tick(&wg_pair_a.wg, 30000);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1 && wg_pair_a.sizes[wg_pair_a.head % 16] == 32);
}
static void test_counter(void)
{
    wg_pair_handshake();
    struct wg_session *s = wg_pair_a.peers[0].session;
    wg_tick(&wg_pair_a.wg, 6000);
    wg_tick(&wg_pair_b.wg, 6000);
    wg_slot_key(s, s->current)->counter = WG_REKEY_AFTER_MESSAGES;
    wg_pair_send_packet(&wg_pair_a, 60);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 2 &&
          le32(wg_pair_a.wire[(wg_pair_a.tail - 1) % 16]) == 1);
    wg_pair_pump();
    wg_tick(&wg_pair_a.wg, 12000);
    wg_tick(&wg_pair_b.wg, 12000);
    wg_slot_key(s, s->current)->counter = WG_REJECT_AFTER_MESSAGES;
    unsigned delivered = wg_pair_b.delivered;
    wg_pair_send_packet(&wg_pair_a, 60);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1 && le32(wg_pair_a.wire[wg_pair_a.head % 16]) == 1);
    wg_pair_pump();
    CHECK(wg_pair_b.delivered == delivered + 1);
}
static void test_lengths(void)
{
    wg_pair_handshake();
    uint8_t buf[WG_PACKET_SIZE] = {0};
    CHECK(wg_send(&wg_pair_a.wg, wg_pair_a.peers, buf, WG_MTU + 1, sizeof buf) == -1);
    CHECK(wg_send(&wg_pair_a.wg, wg_pair_a.peers, buf, 60, 91) == -1);
    for (unsigned type = 0; type <= 5; type++)
        for (size_t n = 0; n < 149; n++) {
            memset(buf, 0, sizeof buf);
            put_le32(buf, type);
            CHECK(wg_input(&wg_pair_b.wg, buf, n, wg_pair_endpoint(&type)) == -1);
        }
}
int main(void)
{
    test_replay();
    test_queue_and_peers();
    test_timers();
    test_armed_after_scan();
    test_rekey_time();
    test_counter();
    test_lengths();
    fd_printf(1, "size struct wg_peer: %zu bytes\n", sizeof(struct wg_peer));
    fd_printf(1, "size struct wg: %zu bytes\n", sizeof(struct wg));
    return 0;
}

/* WireGuard cookie replies and per-source and aggregate handshake limits. */
#include "base/feature.h"
#include "base/fmt.h"
#include "metrics/metrics.h"
#include "wg_pair.h"

static void check_handshake_metrics(void)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    static char scrape[32768];
    CHECK(metrics_client(scrape, sizeof scrape) < sizeof scrape);
    const char *const names[] = {
        "wireguard_message_initiation_tx_attempt_initial",
        "wireguard_message_initiation_tx_attempt_retry",
        "wireguard_message_response_tx_attempt",
        "wireguard_message_cookie_reply_tx_attempt",
        "wireguard_handshake_initiator_completed",
        "wireguard_handshake_responder_completed",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        char line[128];
        fmt(line, sizeof line, "\n%s 1\n", names[i]);
        CHECK(strstr(scrape, line));
    }
}

static void test_cookie(void)
{
    wg_pair_setup();
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t original[148];
    memcpy(original, wg_pair_a.wire[0], sizeof original);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    CHECK(!wg_pair_b.peers[0].session && wg_pair_b.tail == 1 && le32(wg_pair_b.wire[0]) == 3 &&
          !wg_pair_b.roamed);
    uint8_t replybuf[64];
    memcpy(replybuf, wg_pair_b.wire[0], 64);
    replybuf[63] ^= 1;
    CHECK(wg_pair_feed(&wg_pair_a, replybuf, 64) == -1);
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    CHECK(!wg_pair_a.delivered);
    uint64_t deadline = wg_pair_exact_deadline(&wg_pair_a.wg);
    CHECK(deadline >= 5000 && deadline < 5334);
    wg_tick(&wg_pair_a.wg, deadline);
    wg_tick(&wg_pair_b.wg, deadline);
    wg_pair_pump();
    CHECK(wg_pair_b.delivered == 1 && wg_pair_b.roamed == 2);
    check_handshake_metrics();
    /* A timestamp replay is rejected even with a correct MAC1. */
    wg_pair_b.wg.under_load_until = 0;
    CHECK(wg_pair_feed(&wg_pair_b, original, sizeof original) == -1);
    /* A fresh endpoint must prove possession of a cookie for that endpoint. */
    wg_tick(&wg_pair_a.wg, deadline + WG_REJECT_AFTER_TIME);
    wg_tick(&wg_pair_b.wg, deadline + WG_REJECT_AFTER_TIME);
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t attempt[148];
    memcpy(attempt, wg_pair_a.wire[wg_pair_a.head % 16], 148);
    wg_pair_a.head = wg_pair_a.tail;
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    uint32_t wrong_endpoint = 456;
    size_t replies = wg_pair_b.tail;
    CHECK(wg_input(&wg_pair_b.wg, attempt, 148, wg_pair_endpoint(&wrong_endpoint)) == -1);
    CHECK(wg_pair_b.tail == replies + 1 && le32(wg_pair_b.wire[replies % 16]) == 3);
}
static void test_source_limit(void)
{
    wg_pair_setup();
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    uint64_t deadline = wg_pair_exact_deadline(&wg_pair_a.wg);
    wg_tick(&wg_pair_a.wg, deadline);
    wg_tick(&wg_pair_b.wg, deadline);
    uint8_t valid[148];
    memcpy(valid, wg_pair_a.wire[wg_pair_a.head % 16], 148);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    for (unsigned i = 0; i < 3; i++)
        CHECK(wg_pair_feed(&wg_pair_b, valid, sizeof valid) == -1);
    /* Consume this source's burst with authenticated replays. A fresh, valid
     * handshake is then refused until the source bucket refills. */
    wg_tick(&wg_pair_a.wg, deadline + 6000);
    memcpy(valid, wg_pair_a.wire[wg_pair_a.head % 16], 148);
    wg_pair_a.head = wg_pair_a.tail;
    CHECK(wg_pair_feed(&wg_pair_b, valid, sizeof valid) == -1);
    wg_tick(&wg_pair_b.wg, deadline + 51);
    CHECK(wg_pair_feed(&wg_pair_b, valid, sizeof valid) == 0);
}
/* Give an initiation the source-bound cookie through the public byte interface. */
static void source_cookie(uint8_t init[148], uint32_t source)
{
    uint8_t cookie[16], key[32];
    memset(init + 132, 0, 16);
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == -1);
    CHECK(wg_pair_b.tail == wg_pair_b.head + 1 && le32(wg_pair_b.wire[wg_pair_b.head % 16]) == 3);
    uint8_t *replybuf = wg_pair_b.wire[wg_pair_b.head++ % 16];
    wg_label_key(key, "cookie--", &wg_pair_b.wg.public_key);
    CHECK(crypto_xaead_open(cookie, key, replybuf + 8, (struct crypto_bytes){replybuf + 32, 32},
                            (struct crypto_bytes){init + 116, 16}) == 0);
    crypto_blake2s(init + 132, 16, cookie, 16, init, 132);
}
static void test_source_replacement(void)
{
    wg_pair_setup();
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t init[148];
    memcpy(init, wg_pair_a.wire[wg_pair_a.head++ % 16], 148);
    for (uint32_t source = 1; source <= 32; source++) {
        source_cookie(init, source);
        CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) ==
              (source == 1 ? 0 : -1));
        wg_pair_b.head = wg_pair_b.tail;
    }
    /* Refresh source 1, so source 2 is the LRU victim at capacity. */
    wg_tick(&wg_pair_b.wg, 1);
    source_cookie(init, 1);
    uint32_t source = 1;
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == -1);
    wg_tick(&wg_pair_a.wg, 6000);
    memcpy(init, wg_pair_a.wire[wg_pair_a.head % 16], 148);
    wg_pair_a.head = wg_pair_a.tail;
    wg_tick(&wg_pair_b.wg, 21);
    source = 33;
    source_cookie(init, source);
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == 0);
    wg_pair_b.head = wg_pair_b.tail;
    unsigned has1 = 0, has2 = 0, has33 = 0;
    for (unsigned i = 0; i < WG_RATE_SOURCES; i++) {
        CHECK(wg_pair_b.wg.rate[i].len == 4);
        uint32_t ip;
        memcpy(&ip, wg_pair_b.wg.rate[i].ip, sizeof ip);
        has1 += ip == 1;
        has2 += ip == 2;
        has33 += ip == 33;
    }
    CHECK(has1 && !has2 && has33);
}
static void test_aggregate_limit(void)
{
    wg_pair_setup();
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t init[148];
    memcpy(init, wg_pair_a.wire[wg_pair_a.head++ % 16], 148);
    uint32_t source = 1;
    source_cookie(init, source);
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == 0);
    wg_pair_b.head = wg_pair_b.tail;
    wg_tick(&wg_pair_b.wg, 21);
    /* Churning source IPs must not reset the total handshake-work budget. */
    for (source = 2; source <= 161; source++) {
        source_cookie(init, source);
        (void)wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source));
        wg_pair_b.head = wg_pair_b.tail;
    }
    wg_tick(&wg_pair_a.wg, 6000);
    memcpy(init, wg_pair_a.wire[wg_pair_a.head % 16], 148);
    wg_pair_a.head = wg_pair_a.tail;
    source = 162;
    source_cookie(init, source);
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == -1 &&
          wg_pair_b.head == wg_pair_b.tail);
    wg_tick(&wg_pair_b.wg, 42);
    CHECK(wg_input(&wg_pair_b.wg, init, 148, wg_pair_endpoint(&source)) == 0);
    wg_pair_b.head = wg_pair_b.tail;
}
static void test_source_flood_isolation(void)
{
    wg_pair_setup();
    wg_pair_b.wg.under_load_until = UINT64_MAX;
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t attack[148], legit[148];
    memcpy(attack, wg_pair_a.wire[wg_pair_a.head++ % 16], 148);
    uint32_t source = 1;
    source_cookie(attack, source);
    /* Rejected replays from one source must leave credit for another source. */
    for (unsigned i = 0; i < 159; i++) {
        (void)wg_input(&wg_pair_b.wg, attack, 148, wg_pair_endpoint(&source));
        wg_pair_b.head = wg_pair_b.tail;
    }
    wg_tick(&wg_pair_a.wg, 6000);
    memcpy(legit, wg_pair_a.wire[wg_pair_a.head++ % 16], 148);
    wg_tick(&wg_pair_b.wg, 21);
    source_cookie(legit, 2);
    for (unsigned i = 0; i < 14; i++) {
        CHECK(wg_input(&wg_pair_b.wg, attack, 148, wg_pair_endpoint(&source)) == -1);
        wg_pair_b.head = wg_pair_b.tail;
    }
    source = 2;
    CHECK(wg_input(&wg_pair_b.wg, legit, 148, wg_pair_endpoint(&source)) == 0);
}
/* Feed b n copies of a captured initiation from another source at b's current
 * time, and count the cookie replies b sends back. */
static unsigned flood(const uint8_t init[148], unsigned n)
{
    uint32_t attacker = 456;
    unsigned replies = 0;
    wg_pair_b.head = wg_pair_b.tail;
    for (unsigned i = 0; i < n; i++) {
        uint8_t copy[148];
        memcpy(copy, init, sizeof copy);
        CHECK(wg_input(&wg_pair_b.wg, copy, sizeof copy, wg_pair_endpoint(&attacker)) == -1);
        if (wg_pair_b.tail != wg_pair_b.head) {
            CHECK(wg_pair_b.tail == wg_pair_b.head + 1 &&
                  le32(wg_pair_b.wire[wg_pair_b.head % 16]) == 3);
            replies++;
        }
        wg_pair_b.head = wg_pair_b.tail;
    }
    return replies;
}
static void test_under_load(void)
{
    wg_pair_setup();
    wg_pair_send_packet(&wg_pair_a, 60);
    uint8_t replayed[148];
    memcpy(replayed, wg_pair_a.wire[wg_pair_a.head % 16], sizeof replayed);
    wg_pair_pump();
    CHECK(wg_pair_b.delivered == 1);
    /* Below the threshold, replays are refused by their timestamp, never by cookie. */
    for (uint64_t t = 1000; t <= 3000; t += 1000) {
        wg_tick(&wg_pair_b.wg, t);
        CHECK(flood(replayed, WG_UNDER_LOAD_HANDSHAKES - 1) == 0);
    }
    /* The message that reaches the threshold, and every one after it, gets a cookie
     * reply instead of DH work: even a real peer without a cookie is not processed. */
    CHECK(flood(replayed, 1) == 1 && flood(replayed, 50) == 50);
    wg_tick(&wg_pair_a.wg, 3000);
    wg_expire_sending(&wg_pair_a.wg);
    wg_pair_send_packet(&wg_pair_a, 60);
    unsigned roamed = wg_pair_b.roamed;
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    CHECK(wg_pair_b.roamed == roamed && wg_pair_b.tail == wg_pair_b.head + 1 &&
          le32(wg_pair_b.wire[wg_pair_b.head % 16]) == 3);
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    /* The peer retries with MAC2 at its next retransmission, which a renewed flood
     * keeps under load, and completes its handshake. */
    uint64_t retry = wg_pair_exact_deadline(&wg_pair_a.wg);
    CHECK(retry >= 8000 && retry < 8334);
    wg_tick(&wg_pair_a.wg, retry);
    wg_tick(&wg_pair_b.wg, retry);
    CHECK(flood(replayed, WG_UNDER_LOAD_HANDSHAKES) == 1);
    wg_pair_pump();
    CHECK(wg_pair_b.roamed > roamed && wg_pair_b.delivered == 2);
    /* The state ends one second after the last handshake message of the flood. */
    wg_tick(&wg_pair_b.wg, retry + 999);
    CHECK(flood(replayed, 1) == 1);
    wg_tick(&wg_pair_b.wg, retry + 1999);
    CHECK(flood(replayed, 1) == 0);
}
int main(void)
{
    test_cookie();
    test_under_load();
    test_source_limit();
    test_source_replacement();
    test_aggregate_limit();
    test_source_flood_isolation();
    return 0;
}

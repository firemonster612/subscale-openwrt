/* wireguard-go's priority message: when a keypair starts sending, the initiator on the
 * response and the responder on the first packet under it, the callback's packet goes out
 * ahead of the staged ones, once per keypair, rekeys included. */
#include "base/fmt.h"
#include "wg_pair.h"

static unsigned calls[2];
static size_t reply_len = 28;
static size_t priority(void *ctx, struct wg_peer *p, uint8_t *ip, size_t cap)
{
    (void)p;
    calls[ctx == &wg_pair_b]++;
    CHECK(cap == WG_PRIORITY_SIZE && reply_len <= cap);
    memset(ip, 0, reply_len);
    ip[0] = 0x45;
    put_be16(ip + 2, (uint16_t)reply_len);
    return reply_len;
}
static const struct wg_cb with_priority = {
    .output = wg_pair_output,
    .deliver = wg_pair_deliver,
    .endpoint = wg_pair_roam,
    .timestamp = wg_pair_timestamp,
    .endpoint_key = wg_pair_endpoint_key,
    .reply = wg_pair_reply,
    .priority = priority,
};
static void start(void)
{
    struct node_private ka = {{1}}, kb = {{9}};
    memset(&wg_pair_a, 0, sizeof wg_pair_a);
    memset(&wg_pair_b, 0, sizeof wg_pair_b);
    memset(calls, 0, sizeof calls);
    wg_init(&wg_pair_a.wg, &ka, wg_pair_a.peers, 2, &with_priority, &wg_pair_a);
    wg_init(&wg_pair_b.wg, &kb, wg_pair_b.peers, 2, &with_priority, &wg_pair_b);
    CHECK(wg_add(&wg_pair_a.wg, &wg_pair_b.wg.public_key));
    CHECK(wg_add(&wg_pair_b.wg, &wg_pair_a.wg.public_key));
}
/* a's packet starts the first session. a sends its message on b's response, ahead of the
 * staged packet; b sends its own once that message confirms b's keypair. */
static void first_session(void)
{
    start();
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_pump();
    CHECK(calls[0] == 1 && calls[1] == 1);
    CHECK(wg_pair_b.delivered == 2 && wg_pair_b.delivered_lengths[0] == 28 &&
          wg_pair_b.delivered_lengths[1] == 60);
    CHECK(wg_pair_a.delivered == 1 && wg_pair_a.delivered_lengths[0] == 28);
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_send_packet(&wg_pair_b, 60);
    wg_pair_pump();
    CHECK(calls[0] == 1 && calls[1] == 1);
}
/* The rekey after REKEY_AFTER_TIME is a new keypair, with a message each way again. */
static void rekey(void)
{
    uint64_t now = WG_REKEY_AFTER_TIME + 1;
    wg_tick(&wg_pair_a.wg, now);
    wg_tick(&wg_pair_b.wg, now);
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_pump();
    CHECK(calls[0] == 2 && calls[1] == 2);
}
/* A callback with nothing to say sends nothing beyond the keepalive. */
static void nothing(void)
{
    reply_len = 0;
    start();
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_pump();
    CHECK(calls[0] == 1 && calls[1] == 1);
    CHECK(wg_pair_b.delivered == 1 && wg_pair_b.delivered_lengths[0] == 60 &&
          wg_pair_a.delivered == 0);
    reply_len = 28;
}
int main(void)
{
    first_session();
    rekey();
    nothing();
    return 0;
}

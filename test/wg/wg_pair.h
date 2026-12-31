/* Two WireGuard devices joined back to back with a deterministic clock, shared by
 * the wg unit binaries. Each binary is one translation unit, so the devices
 * below are that binary's own; wg_pair_setup() resets them. */
#ifndef SUBSCALE_TEST_WG_PAIR_H
#define SUBSCALE_TEST_WG_PAIR_H
#include "../support/check.h"
#include "base/bytes.h"
#include "proto/noise.h"
#include "wg/wg_internal.h"
#include <stddef.h>
#include <string.h>

struct wg_pair_node {
    struct wg wg;
    struct wg_peer peers[2];
    uint8_t wire[16][WG_PACKET_SIZE];
    size_t sizes[16], head, tail;
    unsigned delivered, roamed;
    uint8_t plaintext[WG_MTU];
    size_t plaintext_len;
    size_t delivered_lengths[16];
    uint64_t wall;
};
static struct wg_pair_node wg_pair_a, wg_pair_b;
static void wg_pair_output(void *ctx, struct wg_peer *p, const uint8_t *buf, size_t n)
{
    struct wg_pair_node *s = ctx;
    (void)p;
    CHECK(s->tail - s->head < 16 && n <= WG_PACKET_SIZE);
    memcpy(s->wire[s->tail % 16], buf, n);
    s->sizes[s->tail++ % 16] = n;
}
/* A test's endpoint is a 32-bit number, which endpoint_key reads as an IPv4 address. */
static inline const struct wg_endpoint *wg_pair_endpoint(const void *id)
{
    return (const struct wg_endpoint *)id;
}
static void wg_pair_reply(void *ctx, const struct wg_endpoint *ep, const uint8_t *buf, size_t n)
{
    (void)ep;
    wg_pair_output(ctx, 0, buf, n);
}
static size_t wg_pair_endpoint_key(void *ctx, const struct wg_endpoint *ep, uint8_t out[18])
{
    (void)ctx;
    memcpy(out, ep, 4);
    out[4] = out[5] = 0;
    return 6;
}
static void wg_pair_roam(void *ctx, struct wg_peer *p, const struct wg_endpoint *ep)
{
    (void)p;
    CHECK(ep);
    ((struct wg_pair_node *)ctx)->roamed++;
}
static void wg_pair_deliver(void *ctx, struct wg_peer *p, uint8_t *buf, size_t n)
{
    struct wg_pair_node *s = ctx;
    (void)p;
    s->delivered++;
    s->plaintext_len = n;
    memcpy(s->plaintext, buf, n);
    if (s->delivered <= 16)
        s->delivered_lengths[s->delivered - 1] = n;
}
static void wg_pair_timestamp(void *ctx, uint8_t out[12])
{
    struct wg_pair_node *s = ctx;
    memset(out, 0, 12);
    out[0] = 0x40;
    put_be32(out + 4, 100 + (uint32_t)(s->wall++ / 1000));
    put_be32(out + 8, (uint32_t)(s->wall % 1000) * 1000000);
}
static const struct wg_cb wg_pair_cb = {
    .output = wg_pair_output,
    .deliver = wg_pair_deliver,
    .endpoint = wg_pair_roam,
    .timestamp = wg_pair_timestamp,
    .endpoint_key = wg_pair_endpoint_key,
    .reply = wg_pair_reply,
};
static inline void wg_pair_setup(void)
{
    struct node_private ka = {{1}}, kb = {{9}};
    memset(&wg_pair_a, 0, sizeof wg_pair_a);
    memset(&wg_pair_b, 0, sizeof wg_pair_b);
    wg_init(&wg_pair_a.wg, &ka, wg_pair_a.peers, 2, &wg_pair_cb, &wg_pair_a);
    wg_init(&wg_pair_b.wg, &kb, wg_pair_b.peers, 2, &wg_pair_cb, &wg_pair_b);
    CHECK(wg_add(&wg_pair_a.wg, &wg_pair_b.wg.public_key));
    CHECK(wg_add(&wg_pair_b.wg, &wg_pair_a.wg.public_key));
}
static inline void wg_pair_transfer(struct wg_pair_node *from, struct wg_pair_node *to)
{
    uint32_t ep = 123;
    while (from->head < from->tail) {
        size_t i = from->head++ % 16;
        wg_input(&to->wg, from->wire[i], from->sizes[i], wg_pair_endpoint(&ep));
    }
}
static inline void wg_pair_pump(void)
{
    for (unsigned i = 0;
         i < 10 && (wg_pair_a.head < wg_pair_a.tail || wg_pair_b.head < wg_pair_b.tail); i++) {
        wg_pair_transfer(&wg_pair_a, &wg_pair_b);
        wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    }
    CHECK(wg_pair_a.head == wg_pair_a.tail && wg_pair_b.head == wg_pair_b.tail);
}
static inline void wg_pair_send_packet(struct wg_pair_node *s, size_t n)
{
    uint8_t pkt[WG_PACKET_SIZE] = {0};
    pkt[16] = 0x45;
    put_be16(pkt + 18, (uint16_t)n);
    for (size_t i = 20; i < n; i++)
        pkt[16 + i] = (uint8_t)i;
    CHECK(wg_send(&s->wg, s->peers, pkt, n, sizeof pkt) == 0);
}
static inline void wg_pair_handshake(void)
{
    wg_pair_setup();
    wg_pair_send_packet(&wg_pair_a, 60);
    wg_pair_pump();
    CHECK(wg_pair_b.delivered == 1 && wg_pair_b.plaintext_len == 60 &&
          wg_pair_b.plaintext[0] == 0x45);
    wg_pair_send_packet(&wg_pair_b, 1280);
    wg_pair_pump();
    CHECK(wg_pair_a.delivered == 1 && wg_pair_a.plaintext_len == 1280);
}
/* Give node's session a new current keypair with indexes local and remote, as a handshake it
 * initiated would. */
static inline void wg_pair_rekey(struct wg_pair_node *node, uint32_t local, uint32_t remote)
{
    struct noise noise;
    noise_init(&noise, "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
    struct wg_session *session = node->peers->session;
    wg_session_initiated(&node->wg, session, &noise, (struct wg_indexes){local, remote});
    CHECK(wg_slot_key(session, session->current)->local == local);
}
/* Capture independently encrypted records and reorder them at the byte seam. */
static inline size_t wg_pair_capture(uint8_t out[WG_PACKET_SIZE], size_t len)
{
    size_t i = wg_pair_a.tail % 16;
    wg_pair_send_packet(&wg_pair_a, len);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1);
    size_t n = wg_pair_a.sizes[i];
    memcpy(out, wg_pair_a.wire[i], n);
    wg_pair_a.head = wg_pair_a.tail;
    return n;
}
/* wg_next_deadline may be early after traffic, until wg_tick scans. Scan now
 * and return the exact deadline, without advancing the clock. */
static inline uint64_t wg_pair_exact_deadline(struct wg *w)
{
    w->scan_at = 0;
    wg_tick(w, w->now);
    return wg_next_deadline(w);
}
static inline int wg_pair_feed(struct wg_pair_node *s, const uint8_t *buf, size_t n)
{
    uint8_t copy[WG_PACKET_SIZE];
    uint32_t ep = 123;
    CHECK(n <= sizeof copy);
    memcpy(copy, buf, n);
    return wg_input(&s->wg, copy, n, wg_pair_endpoint(&ep));
}
#endif

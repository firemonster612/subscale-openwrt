/* WireGuard Noise_IKpsk2 handshakes and endpoint-bound cookie authentication.
 * Behavior follows wireguard-go/device/{noise-protocol,cookie}.go.
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: MIT */
#include "base/bytes.h"
#include "base/feature.h"
#include "base/key.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/noise.h"
#include "wg/wg.h"
#include "wg/wg_internal.h"
#include <stdint.h>
#include <string.h>

void wg_label_key(uint8_t out[WG_KEY_SIZE], const char label[WG_LABEL_SIZE],
                  const struct node_public *pub)
{
    uint8_t data[WG_LABEL_SIZE + WG_KEY_SIZE];
    memcpy(data, label, WG_LABEL_SIZE);
    memcpy(data + WG_LABEL_SIZE, pub->b, WG_KEY_SIZE);
    crypto_blake2s(out, WG_KEY_SIZE, 0, 0, data, sizeof data);
}
static void begin(struct noise *s, const struct node_public *responder)
{
    noise_init(s, "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
    const char ident[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    noise_mix_hash(s, ident, sizeof ident - 1);
    noise_mix_hash(s, responder->b, sizeof responder->b);
}
/* MixKeyAndHash uses HKDF's third block as the cipher key; ordinary MixKey
 * only needs two. Keep this WireGuard-specific PSK step out of shared Noise. */
static void psk_mix(struct noise *s)
{
    static const uint8_t zero_psk[WG_KEY_SIZE]; /* Tailnet peers use WireGuard's default PSK. */
    uint8_t prk[WG_KEY_SIZE], block[WG_KEY_SIZE + 1];
    crypto_hmac_blake2s(prk, s->ck, sizeof prk, zero_psk, sizeof zero_psk);
    block[0] = 1;
    crypto_hmac_blake2s(s->ck, prk, sizeof prk, block, 1);
    memcpy(block, s->ck, WG_KEY_SIZE);
    block[WG_KEY_SIZE] = 2;
    crypto_hmac_blake2s(block, prk, sizeof prk, block, sizeof block);
    noise_mix_hash(s, block, WG_KEY_SIZE);
    block[WG_KEY_SIZE] = 3;
    crypto_hmac_blake2s(s->key, prk, sizeof prk, block, sizeof block);
    s->nonce = 0;
    s->keyed = 1;
    crypto_wipe(prk, sizeof prk);
    crypto_wipe(block, sizeof block);
}
/* A fresh receiver index for s, naming its slot (index % WG_MAX_SESSIONS) so
 * wg_lookup_index looks at one session. Peers treat indexes as opaque. */
static uint32_t new_index(struct wg *w, const struct wg_session *s)
{
    uint32_t slot = (uint32_t)(s - w->sessions), index;
    do {
        random_bytes(&index, sizeof index);
        index = index % (UINT32_MAX / WG_MAX_SESSIONS) * WG_MAX_SESSIONS + slot;
    } while (!index || wg_lookup_index(w, index));
    return index;
}
/* mac1 and mac2 end the n-byte handshake message at buf. */
static void add_macs(struct wg *w, struct wg_session *s, uint8_t *buf, size_t n)
{
    uint8_t key[WG_KEY_SIZE];
    size_t mac2 = n - WG_MAC_SIZE, mac1 = mac2 - WG_MAC_SIZE;
    wg_label_key(key, "mac1----", &s->peer->public_key);
    crypto_blake2s(buf + mac1, WG_MAC_SIZE, key, sizeof key, buf, mac1);
    memcpy(s->mac1, buf + mac1, WG_MAC_SIZE);
    s->cookie_index = le32(buf + WG_MSG_SENDER);
    memset(buf + mac2, 0, WG_MAC_SIZE);
    if (s->cookie_until && w->now < s->cookie_until)
        crypto_blake2s(buf + mac2, WG_MAC_SIZE, s->cookie, sizeof s->cookie, buf, mac2);
}
static void handshake_sent(struct wg *w, struct wg_session *s)
{
    s->last_activity = w->now;
    s->keepalive = 0;
    s->last_sent = w->now;
    s->sent_handshake = 1;
}
/* 0 when an initiation went out. */
static int send_initiation(struct wg *w, struct wg_session *s, enum metric_id attempt)
{
    if (s->sent_handshake && w->now - s->last_sent < WG_REKEY_TIMEOUT)
        return -1;
    uint8_t buf[WG_INITIATION_SIZE] = {0}, stamp[WG_TIMESTAMP_SIZE];
    struct noise *noise = &s->noise;
    begin(noise, &s->peer->public_key);
    random_bytes(s->ephemeral, sizeof s->ephemeral);
    put_le32(buf, WG_MSG_INITIATION);
    uint32_t index = new_index(w, s);
    put_le32(buf + WG_MSG_SENDER, index);
    crypto_x25519_base(buf + WG_INIT_EPHEMERAL, s->ephemeral);
    noise_mix_hash(noise, buf + WG_INIT_EPHEMERAL, WG_KEY_SIZE);
    noise_mix_key(noise, buf + WG_INIT_EPHEMERAL, WG_KEY_SIZE);
    if (noise_mix_dh(noise, s->ephemeral, s->peer->public_key.b))
        goto fail;
    noise_encrypt_and_hash(noise, buf + WG_INIT_STATIC, w->public_key.b, WG_KEY_SIZE);
    if (noise_mix_dh(noise, w->private_key.b, s->peer->public_key.b))
        goto fail;
    w->cb->timestamp(w->ctx, stamp);
    noise_encrypt_and_hash(noise, buf + WG_INIT_TIMESTAMP, stamp, sizeof stamp);
    s->handshake_index = index;
    add_macs(w, s, buf, sizeof buf);
    if (s->state != WG_SESSION_ESTABLISHED)
        wg_note_session_state(w, s, WG_SESSION_HANDSHAKING);
    handshake_sent(w, s);
    s->retry = w->now + WG_REKEY_TIMEOUT + wg_jitter();
    if (UTS_HAS_CLIENTMETRICS)
        metrics_add(attempt, 1);
    wg_output_packet(w, s, buf, sizeof buf);
    return 0;
fail:
    crypto_wipe(noise, sizeof *noise);
    crypto_wipe(s->ephemeral, sizeof s->ephemeral);
    return -1;
}
void wg_start_handshake(struct wg *w, struct wg_session *s)
{
    if (!send_initiation(w, s, METRIC_WG_INITIATION_INITIAL))
        s->attempts = 0;
}
void wg_retry_handshake(struct wg *w, struct wg_session *s)
{
    (void)send_initiation(w, s, METRIC_WG_INITIATION_RETRY);
}
void wg_expire_sending(struct wg *w)
{
    for (unsigned i = 0; i < w->sessions_used; i++) {
        struct wg_session *s = w->sessions + i;
        if (!s->peer)
            continue;
        crypto_wipe(&s->noise, sizeof s->noise);
        crypto_wipe(s->ephemeral, sizeof s->ephemeral);
        s->handshake_index = 0;
        s->retry = 0;
        s->sent_handshake = 0;
        wg_note_session_state(w, s, WG_SESSION_EXPIRED);
        for (unsigned j = 0; j < WG_KEYPAIRS; j++)
            if (s->keys[j].valid)
                s->keys[j].counter = WG_REJECT_AFTER_MESSAGES;
    }
}
/* Millisecond credit: 50 buys one handshake, 250 permits a burst of five.
 * Scale the aggregate budget to the source table's capacity, bounding work
 * at 640/s with burst 160 even when an attacker churns reachable source IPs.
 * wireguard-go bounds queued work separately; we process it synchronously. */
static int take_credit(struct wg_rate *r, uint64_t now, unsigned scale)
{
    uint64_t elapsed = now - r->last;
    unsigned maximum = 250 * scale;
    unsigned tokens = !r->len || elapsed >= 250 ? maximum : r->credit + (unsigned)elapsed * scale;
    if (tokens > maximum)
        tokens = maximum;
    r->last = now;
    r->len = 1;
    r->credit = (uint16_t)tokens;
    if (tokens <= 50)
        return -1;
    r->credit -= 50;
    return 0;
}
static int rate_allow(struct wg *w, const uint8_t *source, size_t n)
{
    struct wg_rate *entry = 0, *free_entry = 0, *oldest = w->rate;
    for (unsigned i = 0; i < WG_RATE_SOURCES; i++) {
        struct wg_rate *r = w->rate + i;
        if (r->len == n && !memcmp(r->ip, source, n)) {
            entry = r;
            break;
        }
        if (!r->len && !free_entry)
            free_entry = r;
        if (r->last < oldest->last)
            oldest = r;
    }
    if (!entry) {
        entry = free_entry ? free_entry : oldest;
        entry->len = 0;
        memcpy(entry->ip, source, n);
    }
    int ret = take_credit(entry, w->now, 1);
    entry->len = (uint8_t)n;
    if (ret)
        return ret;
    return take_credit(&w->aggregate, w->now, WG_RATE_SOURCES);
}
/* Count one handshake message with a valid MAC1. wireguard-go is under load while
 * its handshake queue is 1/8 full and for UnderLoadAfterTime after; we have no
 * queue, so a second with WG_UNDER_LOAD_HANDSHAKES messages stands in for it. */
static int under_load(struct wg *w)
{
    if (w->now - w->load_since >= WG_UNDER_LOAD_TIME) {
        w->load_since = w->now;
        w->load_count = 0;
    }
    if (++w->load_count >= WG_UNDER_LOAD_HANDSHAKES)
        w->under_load_until = w->now + WG_UNDER_LOAD_TIME;
    return w->now < w->under_load_until;
}
/* Validate MAC1 before any public-key work. Under load, valid MAC2 proves
 * source reachability before the expensive DH or lazy session allocation. */
static int check_macs(struct wg *w, const uint8_t *buf, size_t n, const struct wg_endpoint *src)
{
    uint8_t mac[WG_MAC_SIZE], cookie[WG_COOKIE_SIZE], source[18];
    size_t mac2 = n - WG_MAC_SIZE, mac1 = mac2 - WG_MAC_SIZE;
    crypto_blake2s(mac, sizeof mac, w->mac1_key, sizeof w->mac1_key, buf, mac1);
    if (!crypto_equal(mac, buf + mac1, sizeof mac))
        return -1;
    if (!under_load(w))
        return 0;
    if (!w->cb->endpoint_key || !w->cb->reply)
        return -1;
    size_t len = w->cb->endpoint_key(w->ctx, src, source);
    if (len != 6 && len != 18)
        return -1;
    if (!w->secret_until || w->now >= w->secret_until) {
        random_bytes(w->secret, sizeof w->secret);
        w->secret_until = w->now + WG_COOKIE_REFRESH_TIME;
    }
    crypto_blake2s(cookie, sizeof cookie, w->secret, sizeof w->secret, source, len);
    crypto_blake2s(mac, sizeof mac, cookie, sizeof cookie, buf, mac2);
    if (crypto_equal(mac, buf + mac2, sizeof mac))
        return rate_allow(w, source, len - 2);
    uint8_t reply[WG_COOKIE_REPLY_SIZE] = {0};
    put_le32(reply, WG_MSG_COOKIE_REPLY);
    put_le32(reply + WG_MSG_RECEIVER, le32(buf + WG_MSG_SENDER));
    random_bytes(reply + WG_COOKIE_NONCE, WG_COOKIE_NONCE_SIZE);
    crypto_xaead_seal(reply + WG_COOKIE_SEALED, w->cookie_key, reply + WG_COOKIE_NONCE,
                      (struct crypto_bytes){cookie, sizeof cookie},
                      (struct crypto_bytes){buf + mac1, WG_MAC_SIZE});
    metric_inc(WG_COOKIE);
    w->cb->reply(w->ctx, src, reply, sizeof reply);
    return -1;
}
static int consume_cookie(struct wg *w, const uint8_t *buf)
{
    uint32_t receiver = le32(buf + WG_MSG_RECEIVER);
    struct wg_peer *p = wg_lookup_index(w, receiver);
    if (!p)
        return -1;
    struct wg_session *s = p->session;
    if (s->cookie_index != receiver)
        return -1;
    uint8_t key[WG_KEY_SIZE], cookie[WG_COOKIE_SIZE];
    wg_label_key(key, "cookie--", &p->public_key);
    if (crypto_xaead_open(
            cookie, key, buf + WG_COOKIE_NONCE,
            (struct crypto_bytes){buf + WG_COOKIE_SEALED, WG_COOKIE_SIZE + WG_TAG_SIZE},
            (struct crypto_bytes){s->mac1, sizeof s->mac1}))
        return -1;
    memcpy(s->cookie, cookie, sizeof cookie);
    s->cookie_until = w->now + WG_COOKIE_REFRESH_TIME;
    crypto_wipe(cookie, sizeof cookie);
    return 0;
}
static int consume_initiation(struct wg *w, const uint8_t *buf, const struct wg_endpoint *src)
{
    struct noise noise;
    struct node_public pub;
    uint8_t stamp[WG_TIMESTAMP_SIZE], ephemeral[WG_KEY_SIZE], response[WG_RESPONSE_SIZE] = {0};
    const uint8_t *their_ephemeral = buf + WG_INIT_EPHEMERAL;
    int ret = -1;
    begin(&noise, &w->public_key);
    noise_mix_hash(&noise, their_ephemeral, WG_KEY_SIZE);
    noise_mix_key(&noise, their_ephemeral, WG_KEY_SIZE);
    if (noise_mix_dh(&noise, w->private_key.b, their_ephemeral) ||
        noise_decrypt_and_hash(&noise, pub.b, buf + WG_INIT_STATIC, WG_KEY_SIZE + WG_TAG_SIZE))
        goto out;
    struct wg_peer *p = wg_lookup(w, &pub);
    if (!p)
        goto out;
    if (noise_mix_dh(&noise, w->private_key.b, pub.b) ||
        noise_decrypt_and_hash(&noise, stamp, buf + WG_INIT_TIMESTAMP,
                               WG_TIMESTAMP_SIZE + WG_TAG_SIZE))
        goto out;
    if (memcmp(stamp, p->last_timestamp, sizeof stamp) <= 0 ||
        (p->received_initiation && w->now - p->last_initiation <= WG_INITIATION_INTERVAL))
        goto out;
    struct wg_session *s = wg_session_get(w, p);
    if (!s)
        goto out;
    memcpy(p->last_timestamp, stamp, sizeof stamp);
    p->last_initiation = w->now;
    p->received_initiation = 1;
    uint32_t index = new_index(w, s), sender = le32(buf + WG_MSG_SENDER);
    put_le32(response, WG_MSG_RESPONSE);
    put_le32(response + WG_MSG_SENDER, index);
    put_le32(response + WG_RESP_RECEIVER, sender);
    random_bytes(ephemeral, sizeof ephemeral);
    crypto_x25519_base(response + WG_RESP_EPHEMERAL, ephemeral);
    noise_mix_hash(&noise, response + WG_RESP_EPHEMERAL, WG_KEY_SIZE);
    noise_mix_key(&noise, response + WG_RESP_EPHEMERAL, WG_KEY_SIZE);
    if (noise_mix_dh(&noise, ephemeral, their_ephemeral) || noise_mix_dh(&noise, ephemeral, pub.b))
        goto out;
    psk_mix(&noise);
    noise_encrypt_and_hash(&noise, response + WG_RESP_EMPTY, 0, 0);
    s->peer->io.rx += WG_INITIATION_SIZE;
    wg_authenticated(w, s, src);
    /* An authenticated initiation supersedes an outstanding local handshake. */
    crypto_wipe(&s->noise, sizeof s->noise);
    wg_session_responded(w, s, &noise, (struct wg_indexes){index, sender});
    add_macs(w, s, response, sizeof response);
    handshake_sent(w, s);
    metric_inc(WG_RESPONSE);
    wg_output_packet(w, s, response, sizeof response);
    ret = 0;
out:
    crypto_wipe(&noise, sizeof noise);
    crypto_wipe(ephemeral, sizeof ephemeral);
    return ret;
}
static int consume_response(struct wg *w, const uint8_t *buf, const struct wg_endpoint *src)
{
    uint32_t receiver = le32(buf + WG_RESP_RECEIVER);
    struct wg_peer *p = wg_lookup_index(w, receiver);
    if (!p)
        return -1;
    struct wg_session *s = p->session;
    if (!s->handshake_index || s->handshake_index != receiver)
        return -1;
    /* Authenticate on a copy so a forged response cannot spoil the real one. */
    struct noise noise = s->noise;
    int ret = -1;
    const uint8_t *their_ephemeral = buf + WG_RESP_EPHEMERAL;
    noise_mix_hash(&noise, their_ephemeral, WG_KEY_SIZE);
    noise_mix_key(&noise, their_ephemeral, WG_KEY_SIZE);
    if (noise_mix_dh(&noise, s->ephemeral, their_ephemeral) ||
        noise_mix_dh(&noise, w->private_key.b, their_ephemeral))
        goto out;
    psk_mix(&noise);
    uint8_t empty[1];
    if (noise_decrypt_and_hash(&noise, empty, buf + WG_RESP_EMPTY, WG_TAG_SIZE))
        goto out;
    s->peer->io.rx += WG_RESPONSE_SIZE;
    wg_authenticated(w, s, src);
    wg_session_initiated(w, s, &noise, (struct wg_indexes){receiver, le32(buf + WG_MSG_SENDER)});
    crypto_wipe(&s->noise, sizeof s->noise);
    /* Even without staged IP traffic, confirm the responder's next keypair. */
    wg_send_priority(w, s);
    wg_keepalive(w, s);
    ret = 0;
out:
    crypto_wipe(&noise, sizeof noise);
    return ret;
}
int wg_handshake_input(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src)
{
    uint32_t type = le32(buf);
    if (type == WG_MSG_COOKIE_REPLY)
        return n == WG_COOKIE_REPLY_SIZE ? consume_cookie(w, buf) : -1;
    if ((type == WG_MSG_INITIATION && n == WG_INITIATION_SIZE) ||
        (type == WG_MSG_RESPONSE && n == WG_RESPONSE_SIZE)) {
        if (check_macs(w, buf, n, src))
            return -1;
        return type == WG_MSG_INITIATION ? consume_initiation(w, buf, src)
                                         : consume_response(w, buf, src);
    }
    return -1;
}

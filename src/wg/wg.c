/* WireGuard sessions, staging, transport and replay protection.
 * Behavior follows wireguard-go/device/{send,receive}.go.
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: MIT */
#include "wg/wg.h"
#include "base/bytes.h"
#include "base/key.h"
#include "base/log.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/noise.h"
#include "proto/packet.h"
#include "wg/wg_bulk.h"
#include "wg/wg_internal.h"
#include "wg/wg_lease.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

uint64_t wg_jitter(void)
{
    uint32_t v;
    random_bytes(&v, sizeof v);
    return v % WG_JITTER_MAX;
}
void wg_init(struct wg *w, const struct node_private *priv, struct wg_peer *peers, size_t n,
             const struct wg_cb *cb, void *ctx)
{
    w->private_key = *priv;
    crypto_x25519_base(w->public_key.b, w->private_key.b);
    wg_label_key(w->mac1_key, "mac1----", &w->public_key);
    wg_label_key(w->cookie_key, "cookie--", &w->public_key);
    w->peers = peers;
    w->npeers = n;
    w->cb = cb;
    w->ctx = ctx;
    w->next_timer = UINT64_MAX;
}
/* WireGuard close, one of the four places the pipeline drains (wg_lease.h). */
void wg_close(struct wg *w)
{
    wg_lease_recall();
    for (size_t i = 0; i < w->peers_used; i++)
        wg_remove(w, w->peers + i);
    /* Removed peers, sessions and staging slots are already wiped except for
     * free-list links; the session and staging links are rewritten before reuse. */
    if (w->peers_used)
        memset(w->peers, 0, w->peers_used * sizeof *w->peers);
    crypto_wipe(w, offsetof(struct wg, sessions));
}
/* Count pool pressure and log it at most once a minute. */
static void note_pressure(struct wg *w, uint32_t *count)
{
    struct wg_pressure *q = &w->pressure;
    ++*count;
    if (q->logged && w->now - q->logged < 60000)
        return;
    q->logged = w->now ? w->now : 1;
    log_printf("wg: more peers active than %u sessions: %u evicted, %u refused, "
               "%u packets for unknown sessions",
               (unsigned)WG_MAX_SESSIONS, (unsigned)q->evicted, (unsigned)q->refused,
               (unsigned)q->unknown);
}
static int has_keys(const struct wg_session *s)
{
    _Static_assert(WG_KEYPAIRS == 3, "has_keys reads every keypair");
    return s->keys[0].valid || s->keys[1].valid || s->keys[2].valid;
}
/* Release the FIFO head, wiping plaintext before returning its shared slot. */
static void unstage(struct wg *w, struct wg_session *s)
{
    struct wg_slot head = s->staged_head;
    struct wg_staged *entry = w->staged + wg_slot_index(head);
    s->staged_head = entry->next;
    if (!--s->staged)
        s->staged_tail = (struct wg_slot){0};
    crypto_wipe(entry, sizeof *entry);
    entry->next = w->staged_free;
    w->staged_free = head;
}
void wg_drop_staged(struct wg *w, struct wg_session *s)
{
    while (s->staged)
        unstage(w, s);
}
void wg_note_session_state(struct wg *w, struct wg_session *s, enum wg_session_state state)
{
    if (s->state == state)
        return;
    s->state = (uint8_t)state;
    if (w->cb->session_state)
        w->cb->session_state(w->ctx, s, state);
}
void wg_session_release(struct wg *w, struct wg_session *s)
{
    wg_note_session_state(w, s, WG_SESSION_NONE);
    if (has_keys(s)) {
        for (unsigned j = 0; j < WG_KEYPAIRS; j++)
            if (s->keys[j].valid)
                wg_lease_forget(s->keys[j].local);
        wg_bulk_drain();
        w->live--;
    }
    wg_drop_staged(w, s);
    if (s->peer)
        s->peer->session = 0;
    crypto_wipe(s, sizeof *s);
}
/* A session active within WG_SESSION_BUSY keeps its slot. Sending a handshake
 * counts as activity, so one in flight keeps it too. */
static int busy(const struct wg *w, const struct wg_session *s)
{
    return w->now - s->last_activity < WG_SESSION_BUSY;
}
/* A free slot, else a never-used one, else the least recently active session
 * that is not busy. */
static struct wg_session *session_slot(struct wg *w)
{
    struct wg_session *oldest = 0;
    for (unsigned i = 0; i < w->sessions_used; i++) {
        struct wg_session *s = w->sessions + i;
        if (!s->peer)
            return s;
        if (!busy(w, s) && (!oldest || s->last_activity < oldest->last_activity))
            oldest = s;
    }
    if (w->sessions_used < WG_MAX_SESSIONS)
        return w->sessions + w->sessions_used++;
    note_pressure(w, oldest ? &w->pressure.evicted : &w->pressure.refused);
    return oldest;
}
struct wg_session *wg_session_get(struct wg *w, struct wg_peer *p)
{
    if (p->session)
        return p->session;
    struct wg_session *s = session_slot(w);
    if (!s)
        return 0;
    wg_peer_resume(p, w->now);
    wg_session_release(w, s);
    s->peer = p;
    p->session = s;
    s->last_activity = w->now;
    return s;
}
/* The session's keypair with receiver index idx, or NULL. */
static struct wg_keypair *find_key(struct wg_session *s, uint32_t idx)
{
    for (unsigned j = 0; j < WG_KEYPAIRS; j++)
        if (s->keys[j].valid && s->keys[j].local == idx)
            return s->keys + j;
    return 0;
}
struct wg_peer *wg_lookup_index(struct wg *w, uint32_t receiver)
{
    uint32_t slot = receiver % WG_MAX_SESSIONS;
    if (!receiver || slot >= w->sessions_used)
        return 0;
    struct wg_session *s = w->sessions + slot;
    if (!s->peer)
        return 0;
    return s->handshake_index == receiver || find_key(s, receiver) ? s->peer : 0;
}
static void drop_key(struct wg_session *s, struct wg_slot slot)
{
    struct wg_keypair *k = wg_slot_key(s, slot);
    if (k) {
        wg_lease_forget(k->local);
        crypto_wipe(k, sizeof *k);
    }
}
static struct wg_keypair *send_key(struct wg *w, struct wg_session *s)
{
    struct wg_keypair *k = wg_slot_key(s, s->current);
    return k && k->counter < WG_REJECT_AFTER_MESSAGES && w->now - k->created < WG_REJECT_AFTER_TIME
        ? k
        : 0;
}
/* A completed handshake ends the retry round. */
static void handshake_done(const struct wg *w, struct wg_session *s)
{
    s->peer->io.handshake = w->now;
    s->retry = 0;
    s->attempts = 0;
    s->last_minute = 0;
}
/* A new keypair from a handshake, the caller splitting noise's keys into it. The
 * previous keypair goes to make room. */
static struct wg_keypair *add_keypair(struct wg *w, struct wg_session *s, struct wg_indexes ix)
{
    if (has_keys(s))
        wg_bulk_drain();
    else
        w->live++;
    drop_key(s, s->previous);
    s->previous = (struct wg_slot){0};
    unsigned i = 0;
    while (s->keys[i].valid)
        i++;
    struct wg_keypair *k = s->keys + i;
    memset(k, 0, sizeof *k);
    k->valid = 1;
    k->local = ix.local;
    k->remote = ix.remote;
    k->created = w->now;
    return k;
}
/* The handshake's state goes, and every keypair goes unless renewed in time. */
static void keypair_installed(struct wg *w, struct wg_session *s)
{
    crypto_wipe(s->ephemeral, sizeof s->ephemeral);
    s->handshake_index = 0;
    s->erase = w->now + WG_KEY_ERASE_AFTER;
    wg_note_session_state(w, s, WG_SESSION_ESTABLISHED);
}
void wg_session_initiated(struct wg *w, struct wg_session *s, struct noise *noise,
                          struct wg_indexes ix)
{
    struct wg_keypair *k = add_keypair(w, s, ix);
    noise_split(noise, k->send, k->receive);
    k->initiator = 1;
    if (wg_slot_used(s->next)) {
        drop_key(s, s->current);
        s->previous = s->next;
        s->next = (struct wg_slot){0};
    } else
        s->previous = s->current;
    s->current = wg_slot(k - s->keys);
    metric_inc(WG_INITIATOR_COMPLETE);
    handshake_done(w, s);
    keypair_installed(w, s);
}
void wg_session_responded(struct wg *w, struct wg_session *s, struct noise *noise,
                          struct wg_indexes ix)
{
    struct wg_keypair *k = add_keypair(w, s, ix);
    noise_split(noise, k->receive, k->send);
    drop_key(s, s->next);
    s->next = wg_slot(k - s->keys);
    keypair_installed(w, s);
}
void wg_authenticated(struct wg *w, struct wg_session *s, const struct wg_endpoint *src)
{
    s->last_activity = w->now;
    s->new_handshake = 0;
    if (w->cb->endpoint)
        w->cb->endpoint(w->ctx, s->peer, src);
}
/* Commit replay state only after AEAD authentication. Advancing by a huge
 * attacker-chosen counter therefore cannot discard legitimate traffic. */
static int replay_accept(struct wg_replay *r, uint64_t counter)
{
    if (counter >= WG_REJECT_AFTER_MESSAGES)
        return -1;
    if (counter > r->highest) {
        uint64_t diff = counter - r->highest;
        if (diff >= WG_REPLAY_BITS)
            memset(r->bits, 0, sizeof r->bits);
        else
            for (uint64_t i = r->highest + 1; i <= counter; i++)
                r->bits[(i % WG_REPLAY_BITS) / 64] &= ~(UINT64_C(1) << (i % 64));
        r->highest = counter;
    } else if (r->highest - counter >= WG_REPLAY_BITS)
        return -1;
    uint64_t *block = r->bits + (counter % WG_REPLAY_BITS) / 64,
             bit = UINT64_C(1) << (counter % 64);
    if (*block & bit)
        return -1;
    *block |= bit;
    return 0;
}
/* Queue packet's len plaintext bytes on session's staged list, making room by dropping its
 * oldest packet or the oldest of the session with the most. */
static void stage(struct wg *w, struct wg_session *session, const uint8_t *packet, size_t len)
{
    if (!len && session->staged)
        return;
    if (session->staged == WG_STAGED_PER_PEER)
        unstage(w, session);
    if (!wg_slot_used(w->staged_free) && w->staged_used == WG_STAGED_PACKETS) {
        struct wg_session *largest = session;
        for (unsigned i = 0; i < w->sessions_used; i++)
            if (w->sessions[i].staged > largest->staged)
                largest = w->sessions + i;
        unstage(w, largest);
    }
    /* Hand out never-used slots by count, so their pages stay untouched until needed. */
    struct wg_slot slot = w->staged_free;
    if (!wg_slot_used(slot))
        slot = wg_slot(w->staged_used++);
    struct wg_staged *entry = w->staged + wg_slot_index(slot);
    if (wg_slot_used(w->staged_free))
        w->staged_free = entry->next;
    entry->next = (struct wg_slot){0};
    entry->len = (uint16_t)len;
    memmove(entry->packet + WG_HEADER_SIZE, packet + WG_HEADER_SIZE, len);
    if (wg_slot_used(session->staged_tail))
        w->staged[wg_slot_index(session->staged_tail)].next = slot;
    else
        session->staged_head = slot;
    session->staged_tail = slot;
    session->staged++;
}
const struct wg_staged *wg_staged_newest(const struct wg *w, const struct wg_peer *p,
                                         unsigned *count)
{
    const struct wg_session *s = p ? p->session : NULL;
    *count = s ? s->staged : 0;
    return *count ? &w->staged[wg_slot_index(s->staged_tail)] : NULL;
}
size_t wg_transport_header(uint8_t *buf, size_t len, uint32_t receiver, uint64_t counter)
{
    size_t padded = WG_PADDED(len);
    memset(buf + WG_HEADER_SIZE + len, 0, padded - len);
    put_le32(buf, WG_MSG_TRANSPORT);
    put_le32(buf + WG_MSG_RECEIVER, receiver);
    put_le64(buf + WG_TRANSPORT_COUNTER, counter);
    return padded;
}
void wg_sent(struct wg *w, struct wg_session *s, size_t len)
{
    s->last_activity = w->now;
    s->keepalive = 0;
    if (len && !s->new_handshake) /* data, not a keepalive, awaits a reply */
        s->new_handshake = w->now + WG_KEEPALIVE_TIMEOUT + WG_REKEY_TIMEOUT + wg_jitter();
}
int wg_send(struct wg *w, struct wg_peer *p, uint8_t *buf, size_t len, size_t cap)
{
    size_t padded = WG_PADDED(len);
    if (!p || !p->used || len > WG_MTU || cap < padded + WG_TRANSPORT_SIZE)
        return -1;
    w->armed = 1;
    struct wg_session *s = wg_session_get(w, p);
    if (!s)
        return -1;
    struct wg_keypair *k = send_key(w, s);
    if (!k) {
        stage(w, s, buf, len);
        if (!s->retry)
            wg_start_handshake(w, s);
        return 0;
    }
    uint8_t nonce[WG_NONCE_SIZE];
    wg_nonce(nonce, k->counter);
    wg_transport_header(buf, len, k->remote, k->counter++);
    crypto_aead_seal(buf + WG_HEADER_SIZE, k->send, nonce,
                     (struct crypto_bytes){buf + WG_HEADER_SIZE, padded}, (struct crypto_bytes){0});
    wg_sent(w, s, len);
    wg_output_packet(w, s, buf, padded + WG_TRANSPORT_SIZE);
    if (k->counter > WG_REKEY_AFTER_MESSAGES ||
        (k->initiator && w->now - k->created > WG_REKEY_AFTER_TIME))
        wg_start_handshake(w, s);
    return 0;
}
/* Send the staged packets, starting a handshake when no keypair can. */
static void flush(struct wg *w, struct wg_session *s)
{
    if (!s->staged)
        return;
    if (!send_key(w, s)) {
        if (!s->retry)
            wg_start_handshake(w, s);
        return;
    }
    while (s->staged && send_key(w, s)) {
        struct wg_staged *head = w->staged + wg_slot_index(s->staged_head);
        (void)wg_send(w, s->peer, head->packet, head->len, sizeof head->packet);
        unstage(w, s);
    }
}
void wg_keepalive(struct wg *w, struct wg_session *s)
{
    if (s->staged) {
        flush(w, s);
        return;
    }
    uint8_t packet[WG_TRANSPORT_SIZE] = {0};
    (void)wg_send(w, s->peer, packet, 0, sizeof packet);
}
/* Never starts a handshake: the message belongs to the session just made. */
void wg_send_priority(struct wg *w, struct wg_session *s)
{
    uint8_t buf[WG_TRANSPORT_SIZE + WG_PADDED(WG_PRIORITY_SIZE)];
    if (!w->cb->priority || !send_key(w, s))
        return;
    size_t n = w->cb->priority(w->ctx, s->peer, buf + WG_HEADER_SIZE, WG_PRIORITY_SIZE);
    if (n && n <= WG_PRIORITY_SIZE)
        (void)wg_send(w, s->peer, buf, n, sizeof buf);
}
/* The length an IPv4 or IPv6 header in the plain bytes at ip gives its packet, or 0 when the
 * header is malformed or the packet would not fit plain or the MTU. */
static size_t ip_length(const uint8_t *ip, size_t plain)
{
    size_t length, header = (size_t)(ip[0] & 15) * 4;
    if (plain >= packet_ip_header_len(AF_INET) && ip[0] >> 4 == 4 &&
        header >= packet_ip_header_len(AF_INET) && header <= plain) {
        length = be16(ip + 2);
        if (length < header)
            return 0;
    } else if (plain >= packet_ip_header_len(AF_INET6) && ip[0] >> 4 == 6)
        length = packet_ip_header_len(AF_INET6) + be16(ip + 4);
    else
        return 0;
    return length > plain || length > WG_MTU ? 0 : length;
}
int wg_input_key(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src,
                 const uint8_t *opened_key)
{
    if (n < WG_MESSAGE_TYPE_SIZE)
        return -1;
    w->armed = 1;
    if (le32(buf) != WG_MSG_TRANSPORT)
        return wg_handshake_input(w, buf, n, src);
    if (n < WG_TRANSPORT_SIZE || n > WG_PACKET_SIZE)
        return -1;
    uint32_t receiver = le32(buf + WG_MSG_RECEIVER);
    struct wg_peer *p = wg_lookup_index(w, receiver);
    struct wg_session *s = p ? p->session : 0;
    struct wg_keypair *k = s ? find_key(s, receiver) : 0;
    if (!k) {
        w->pressure.unknown++;
        return -1;
    }
    if (w->now - k->created >= WG_REJECT_AFTER_TIME)
        return -1;
    uint64_t counter = le64(buf + WG_TRANSPORT_COUNTER);
    uint8_t nonce[WG_NONCE_SIZE];
    wg_nonce(nonce, counter);
    /* buf is the caller's to discard on failure, so one AEAD pass will do. */
    if (counter >= WG_REJECT_AFTER_MESSAGES ||
        (opened_key ? !crypto_equal(opened_key, k->receive, WG_KEY_SIZE)
                    : crypto_aead_open_scratch(buf + WG_HEADER_SIZE, k->receive, nonce,
                                               n - WG_HEADER_SIZE)))
        return -1;
    if (replay_accept(&k->replay, counter)) {
        metric_inc(WG_REPLAY);
        return -1;
    }
    p->io.rx += n;
    wg_authenticated(w, s, src);
    if (k == wg_slot_key(s, s->next)) {
        if (wg_slot_used(s->current))
            wg_bulk_drain();
        drop_key(s, s->previous);
        s->previous = s->current;
        s->current = s->next;
        s->next = (struct wg_slot){0};
        metric_inc(WG_RESPONDER_COMPLETE);
        handshake_done(w, s);
        wg_send_priority(w, s);
        flush(w, s);
    }
    k = wg_slot_key(s, s->current);
    if (k && k->initiator && !s->last_minute &&
        w->now - k->created > WG_REJECT_AFTER_TIME - WG_KEEPALIVE_TIMEOUT - WG_REKEY_TIMEOUT) {
        s->last_minute = 1;
        wg_start_handshake(w, s);
    }
    size_t plain = n - WG_TRANSPORT_SIZE;
    if (!plain)
        return 0;
    if (s->keepalive)
        s->another_keepalive = 1;
    else
        s->keepalive = w->now + WG_KEEPALIVE_TIMEOUT;
    uint8_t *ip = buf + WG_HEADER_SIZE;
    size_t length = ip_length(ip, plain);
    if (!length)
        return -1;
    w->cb->deliver(w->ctx, p, ip, length);
    return 0;
}
int wg_input(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src)
{
    return wg_input_key(w, buf, n, src, NULL);
}
unsigned wg_live_peers(const struct wg *w)
{
    return w->live;
}

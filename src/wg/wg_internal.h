/* Operations shared by wg.c (sessions, transport), wg_timers.c, wg_peers.c and
 * wg_handshake.c (handshakes, cookies, rate limits). Callers outside WireGuard
 * use only wg.h. */
#ifndef SUBSCALE_WG_INTERNAL_H
#define SUBSCALE_WG_INTERNAL_H
#include "base/bytes.h"
#include "wg/wg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* struct wg_slot's accessors: whether it names an entry, the slot of pool index index, the
 * keypair it names, and the pool index of a staged packet it names. */
static inline void wg_output_packet(struct wg *w, struct wg_session *s, const uint8_t *buf,
                                    size_t n)
{
    w->cb->output(w->ctx, s->peer, buf, n);
}
static inline int wg_slot_used(struct wg_slot slot)
{
    return slot.one_based;
}
static inline struct wg_slot wg_slot(ptrdiff_t index)
{
    return (struct wg_slot){(uint8_t)(index + 1)};
}
/* The keypair a session slot names, or NULL for none. */
static inline struct wg_keypair *wg_slot_key(struct wg_session *s, struct wg_slot slot)
{
    return slot.one_based ? s->keys + slot.one_based - 1 : NULL;
}
static inline int wg_slot_index(struct wg_slot slot) /* slot is used */
{
    return slot.one_based - 1;
}
/* struct wg_peer_slot's accessors: whether it names a peer, the peer it names, and p's slot. */
static inline int wg_peer_slot_used(struct wg_peer_slot slot)
{
    return slot.one_based;
}
static inline struct wg_peer *wg_peer_at(const struct wg *w, struct wg_peer_slot slot) /* used */
{
    return w->peers + slot.one_based - 1;
}
static inline struct wg_peer_slot wg_peer_slot(const struct wg *w, const struct wg_peer *p)
{
    return (struct wg_peer_slot){(uint16_t)(p - w->peers + 1)};
}
struct wg_session *wg_session_get(struct wg *w, struct wg_peer *p);
/* wg_peers.c: p is taking a session. Its counters carry on while wireguard-go would still hold
 * it, and start again from zero otherwise. */
void wg_peer_resume(struct wg_peer *p, uint64_t now);
/* Wipe a session and its staged packets, detaching it from its peer. */
void wg_note_session_state(struct wg *w, struct wg_session *s, enum wg_session_state state);
void wg_session_release(struct wg *w, struct wg_session *s);
void wg_drop_staged(struct wg *w, struct wg_session *s);
/* The mac1 or cookie key of pub: BLAKE2s of an eight-byte label, "mac1----" or "cookie--",
 * and the key. */
#define WG_LABEL_SIZE 8
void wg_label_key(uint8_t out[WG_KEY_SIZE], const char label[WG_LABEL_SIZE],
                  const struct node_public *pub);
/* A random delay below WG_JITTER_MAX, ms, added to retry and rekey deadlines. */
uint64_t wg_jitter(void);
/* Send an initiation unless one went out within WG_REKEY_TIMEOUT. start begins a new
 * round of attempts; retry is the next attempt of the round the retry timer counts. */
void wg_start_handshake(struct wg *w, struct wg_session *s);
void wg_retry_handshake(struct wg *w, struct wg_session *s);
int wg_handshake_input(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src);
/* The transport AEAD nonce for counter. */
static inline void wg_nonce(uint8_t out[WG_NONCE_SIZE], uint64_t counter)
{
    memset(out, 0, WG_NONCE_SIZE - sizeof counter);
    put_le64(out + WG_NONCE_SIZE - sizeof counter, counter);
}
/* Whether k may seal count more packets now: it exists, has the counters left, has not expired,
 * and, when we initiated it, is not due for a rekey. */
static inline int wg_keypair_sendable(const struct wg *w, const struct wg_keypair *k,
                                      unsigned count)
{
    return k && k->counter <= WG_REKEY_AFTER_MESSAGES - count &&
        w->now - k->created < WG_REJECT_AFTER_TIME &&
        !(k->initiator && w->now - k->created > WG_REKEY_AFTER_TIME);
}
/* Zero the padding after len bytes of plaintext at buf + WG_HEADER_SIZE and write the
 * transport header in front. Returns the padded plaintext length. */
size_t wg_transport_header(uint8_t *buf, size_t len, uint32_t receiver, uint64_t counter);
/* A transport message of len plaintext bytes went out on s: note the activity, and when it
 * carries data, expect a reply. */
void wg_sent(struct wg *w, struct wg_session *s, size_t len);
int wg_input_key(struct wg *w, uint8_t *buf, size_t n, const struct wg_endpoint *src,
                 const uint8_t *opened_key);
void wg_authenticated(struct wg *w, struct wg_session *s, const struct wg_endpoint *src);
/* A new keypair's receiver indexes: ours, which the peer puts in its packets, and its. */
struct wg_indexes {
    uint32_t local, remote;
};
/* Install the keypair a handshake derived. Our initiation's keypair sends at once; a
 * response's waits as next until the initiator's first transport message confirms it. */
void wg_session_initiated(struct wg *w, struct wg_session *s, struct noise *noise,
                          struct wg_indexes ix);
void wg_session_responded(struct wg *w, struct wg_session *s, struct noise *noise,
                          struct wg_indexes ix);
/* Send the staged packets, or with none an empty keepalive packet. Starts a handshake
 * when no keypair can send. */
void wg_keepalive(struct wg *w, struct wg_session *s);
/* SendPriorityMessage: the priority callback's packet, on a keypair that can send. */
void wg_send_priority(struct wg *w, struct wg_session *s);
#endif

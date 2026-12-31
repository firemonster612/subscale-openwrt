/* Leases of a keypair's key to threads off the loop, and the seal and open they run. */
#include "wg/wg_lease.h"
#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "base/bytes.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "crypto/crypto_aead.h"
#include "wg/wg.h"
#include "wg/wg_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const struct wg_lease_holder *lease_holder;

size_t wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                     size_t len)
{
    uint8_t nonce[WG_NONCE_SIZE];
    uint8_t *body = pkt + WG_HEADER_SIZE;
    size_t padded = wg_transport_header(pkt, len, l->receiver, l->counter + i);
    wg_nonce(nonce, l->counter + i);
    crypto_aead_seal_ctx(ctx, body, l->key, nonce, (struct crypto_bytes){body, padded},
                         (struct crypto_bytes){0});
    return padded + WG_TRANSPORT_SIZE;
}
int wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n)
{
    uint8_t nonce[WG_NONCE_SIZE];
    wg_nonce(nonce, le64(pkt + WG_TRANSPORT_COUNTER));
    return !crypto_aead_open_ctx(ctx, pkt + WG_HEADER_SIZE, l->key, nonce, n - WG_HEADER_SIZE);
}
int wg_lease_offer(struct wg *w, struct wg_peer *p, unsigned count, struct wg_send_offer *o)
{
    struct wg_session *s = p->session;
    struct wg_keypair *k = s ? wg_slot_key(s, s->current) : NULL;
    if (!wg_keypair_sendable(w, k, count))
        return 0;
    *o = (struct wg_send_offer){.session = s, .keypair = k};
    memcpy(o->lease.key, k->send, sizeof o->lease.key);
    o->lease.receiver = k->remote;
    o->lease.counter = k->counter;
    return 1;
}
void wg_lease_reserve(struct wg *w, const struct wg_send_offer *o, const struct wg_work *jobs,
                      unsigned count)
{
    o->keypair->counter += count;
    w->armed = 1;
    wg_sent(w, o->session, jobs[0].n);
}
struct wg_peer *wg_lease_receive(struct wg *w, uint32_t receiver, struct wg_lease *l)
{
    struct wg_peer *p = wg_lookup_index(w, receiver);
    struct wg_session *s = p ? p->session : NULL;
    struct wg_keypair *k = s ? wg_slot_key(s, s->current) : NULL;
    if (!k || k->local != receiver || w->now - k->created >= WG_REJECT_AFTER_TIME)
        return NULL;
    if (l) {
        memcpy(l->key, k->receive, sizeof l->key);
        l->receiver = receiver;
        l->counter = 0;
    }
    return p;
}
int wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                   const struct wg_endpoint *src)
{
    return wg_input_key(w, pkt, n, src, l->key);
}
void wg_lease_hold(const struct wg_lease_holder *holder)
{
    lease_holder = holder;
}
void wg_lease_recall(void)
{
    if (lease_holder)
        lease_holder->recall();
}
int wg_lease_send_ready(const struct node_public *peer, const struct netaddr *addr)
{
    return !lease_holder || lease_holder->ready(peer, addr);
}
void wg_lease_forget(uint32_t local)
{
    if (lease_holder)
        lease_holder->forget(local);
}
int wg_lease_holds(int fd)
{
    return lease_holder && lease_holder->holds(fd);
}
int wg_lease_enabled(void)
{
    return lease_holder && lease_holder->enabled();
}
#endif

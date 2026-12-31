/* Leases: what a thread off the event loop needs to seal or open packets with one keypair, so
 * it never reads a session. The loop takes a lease, the thread seals or opens with it, and the
 * loop hands opened packets back to WireGuard. The cipher helpers (wg_workers.c) and the bulk
 * pipeline (src/pipe) both seal and open this way. */
#ifndef SUBSCALE_WG_LEASE_H
#define SUBSCALE_WG_LEASE_H
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include <openssl/types.h>
#include <stddef.h>
#include <stdint.h>
struct netaddr;
struct wg_work; /* wg_bulk.h declares it only when helpers are built */
/* A copy of one keypair's send or receive key. For sealing, receiver is the peer's index for us
 * and counter the first of the counters the loop reserved; for opening, receiver is our index. */
struct wg_lease {
    uint8_t key[WG_KEY_SIZE];
    uint32_t receiver;
    uint64_t counter;
};
/* Seal len plaintext bytes at pkt + WG_HEADER_SIZE as l's packet i: pad them, write the
 * transport header with counter l->counter + i in front, and seal. Returns the message length. */
size_t wg_lease_seal(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint64_t i, uint8_t *pkt,
                     size_t len);
/* Open the transport message pkt[0, n) in place with l's key. Returns whether its tag checks. */
int wg_lease_open(EVP_CIPHER_CTX *ctx, const struct wg_lease *l, uint8_t *pkt, size_t n);

/* The loop's side of a send lease: p's current keypair, when it may seal count more packets
 * now, and its lease. offer reserves nothing, so the loop may still decline; reserve then takes
 * the count counters from that keypair and accounts for the packets' ciphertext bytes. */
struct wg_send_offer {
    struct wg_lease lease;
    struct wg_session *session;
    struct wg_keypair *keypair;
};
int wg_lease_offer(struct wg *w, struct wg_peer *p, unsigned count, struct wg_send_offer *o);
void wg_lease_reserve(struct wg *w, const struct wg_send_offer *o, const struct wg_work *jobs,
                      unsigned count);
/* A receive lease on the current keypair whose index for us is receiver, when it may still
 * receive. Returns its peer, or NULL. Pass a NULL lease to check without copying the key. */
struct wg_peer *wg_lease_receive(struct wg *w, uint32_t receiver, struct wg_lease *l);
/* Hand WireGuard the transport message pkt[0, n), opened with l, from src. */
int wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                   const struct wg_endpoint *src);

/* Only the pipeline (src/pipe) holds leases across loop callbacks. Its threads use copies, never
 * loop state, so wg and magicsock change sessions, peers and paths without waiting for it; the
 * loop checks every packet it hands back. They reach it, as it sits above them, through what it
 * registers: recall finishes every group in flight and stops receiving, only before a socket
 * closes and at teardown; ready waits only when the loop's UDP destination has sends queued;
 * forget drops what it holds of the keypair whose index for us is local, before that keypair is
 * wiped; holds reports active pipeline work on the socket the loop knows as fd; enabled answers
 * whether bulk groups may go to the pipeline. With nothing registered, ready answers 1, holds
 * and enabled answer 0, and recall and forget return at once. */
struct wg_lease_holder {
    void (*recall)(void);
    int (*ready)(const struct node_public *peer, const struct netaddr *addr);
    void (*forget)(uint32_t local);
    int (*holds)(int fd);
    int (*enabled)(void);
};
#if WG_CRYPTO_WORKERS
void wg_lease_hold(const struct wg_lease_holder *holder);
void wg_lease_recall(void);
int wg_lease_send_ready(const struct node_public *peer, const struct netaddr *addr);
void wg_lease_forget(uint32_t local);
int wg_lease_holds(int fd);
int wg_lease_enabled(void);
#else
static inline void wg_lease_recall(void)
{
}
static inline int wg_lease_send_ready(const struct node_public *peer, const struct netaddr *addr)
{
    (void)peer;
    (void)addr;
    return 1;
}
static inline void wg_lease_forget(uint32_t local)
{
    (void)local;
}
static inline int wg_lease_holds(int fd)
{
    (void)fd;
    return 0;
}
static inline int wg_lease_enabled(void)
{
    return 0;
}
#endif
#endif

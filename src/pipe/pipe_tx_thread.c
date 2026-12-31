/* The send ring's threads: lanes seal entries, and the sender sends them in ring order. */
#define _GNU_SOURCE
#include "base/bell.h"
#include "base/netaddr.h"
#include "base/udp_batch.h"
#include "crypto/crypto.h"
#include "pipe/pipe_ring.h"
#include "wg/wg.h"
#include "wg/wg_lease.h"
#include <errno.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

void *pipe_tx_seal(void *lane)
{
    struct pipe_lane *l = lane;
    struct pipe_tx_ring *ring = l->ring;
    struct wg_lease lease;
    static const uint8_t zero[WG_KEY_SIZE];
    pthread_setname_np(pthread_self(), "uts-seal");
    for (unsigned i = l->index;; i += ring->lanes) {
        struct pipe_tx_entry *e = &ring->entry[i % PIPE_TX_DEPTH];
        bell_take(&e->plain);
        if (atomic_load(&ring->stop) || !atomic_exchange(&e->key_pending, 0))
            break;
        lease = e->lease;
        crypto_wipe(e->lease.key, sizeof e->lease.key);
        for (unsigned j = 0; j < e->count && !atomic_load(&ring->stop); j++)
            e->len[j] = (uint16_t)wg_lease_seal(l->cipher, &lease, j, e->packets[j], e->len[j]);
        crypto_wipe(lease.key, sizeof lease.key);
        if (!EVP_EncryptInit_ex2(l->cipher, NULL, zero, zero, NULL))
            abort();
        bell_ring(&e->sealed);
    }
    pipe_lane_exit(l);
    return NULL;
}
static void advance(struct pipe_tx_ring *r, unsigned steps)
{
    unsigned activity = atomic_load_explicit(&r->activity, memory_order_relaxed);
    atomic_store_explicit(&r->activity, activity + steps, memory_order_relaxed);
}
static int wait_writable(struct pipe_tx_ring *r, struct pipe_tx_entry *e)
{
    struct pollfd wait[] = {{e->fd, POLLOUT, 0}, {r->interrupt, POLLIN, 0}};
    int rc;
    advance(r, 1);
    do
        rc = poll(wait, 2, -1);
    while (rc < 0 && errno == EINTR);
    advance(r, 1);
    if (rc < 0)
        e->error = errno;
    return rc > 0 && !wait[1].revents;
}
/* Resume at the first unsent message. If GSO fails with EIO, rebuild from the first unsent
 * datagram with segmentation off. */
static int send_batch(struct udp_batch *b, struct pipe_tx_entry *e, struct pipe_tx_ring *r,
                      unsigned end, const unsigned *message)
{
    unsigned begin = e->successful;
    for (unsigned m = 0; !atomic_load(&r->stop);) {
        int sent = udp_batch_send(e->fd, b, m);
        if (sent > 0) {
            m += (unsigned)sent;
            unsigned first = e->successful;
            while (first < end && message[first - begin] < m)
                e->bytes += e->len[first++];
            e->successful = first;
            if (m == b->n)
                return 1;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
            if (errno == EIO && b->gso) {
                e->gso_failed = 1;
                b->gso = 0;
                return 1;
            }
            e->error = errno;
            return 0;
        }
        if (!wait_writable(r, e))
            return 0;
    }
    return 0;
}
static void send_group(struct udp_batch *b, struct pipe_tx_entry *e, struct pipe_tx_ring *r)
{
    b->gso = e->to.gso && !r->gso_disabled[netaddr_slot(e->to.addr.family)];
    b->sentinel = e->to.sentinel;
    while (e->successful < e->count) {
        unsigned first = e->successful;
        unsigned end = e->count - first > UDP_BATCH_DGRAMS ? first + UDP_BATCH_DGRAMS : e->count;
        unsigned message[UDP_BATCH_DGRAMS];
        udp_batch_reset(b);
        udp_batch_to(b, &e->to.addr, end - first);
        for (unsigned j = first; j < end; j++)
            message[j - first] = udp_batch_add(b, NULL, 0, e->packets[j], e->len[j]);
        udp_batch_end(b);
        if (!send_batch(b, e, r, end, message))
            return;
        if (e->successful < e->count)
            advance(r, 2);
    }
}
void *pipe_tx_send(void *lane)
{
    struct pipe_lane *l = lane;
    struct pipe_tx_ring *r = l->ring;
    pthread_setname_np(pthread_self(), "uts-udp-send");
    struct udp_batch batch = {0};
    for (unsigned i = 0;; i++) {
        struct pipe_tx_entry *e = &r->entry[i % PIPE_TX_DEPTH];
        bell_take(&e->sealed);
        if (atomic_load(&r->stop))
            break;
        send_group(&batch, e, r);
        if (e->gso_failed)
            r->gso_disabled[netaddr_slot(e->to.addr.family)] = 1;
        bell_ring(&e->sent);
    }
    pipe_tx_close_sockets(r);
    pipe_lane_exit(l);
    return NULL;
}

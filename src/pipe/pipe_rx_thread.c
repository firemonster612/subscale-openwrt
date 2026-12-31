/* The receive ring's threads: the reader fills entries from a stream's socket, and lanes open
 * them. Both wait between streams until the loop starts the next one or tells them to quit. */
#define _GNU_SOURCE
#include "base/bell.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/netaddr.h"
#include "base/udp_batch.h"
#include "crypto/crypto.h"
#include "pipe/pipe.h"
#include "pipe/pipe_ring.h"
#include "wg/wg.h"
#include "wg/wg_lease.h"
#include <errno.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/types.h>
#include <unistd.h>
/* glibc declares poll in sys/poll.h. musl requires poll.h. */
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

enum {
    RX_TRAIN_PACKETS = 64 /* the bits of pipe_rx_entry.ok */
};
void pipe_rx_signal(int fd)
{
    while (eventfd_write(fd, 1) < 0 && errno == EINTR)
        ;
}
void pipe_rx_notify(struct pipe_rx_ring *ring)
{
    if (!atomic_exchange(&ring->notified, 1))
        pipe_rx_signal(ring->ready);
}
unsigned pipe_rx_classify(const struct pipe_rx_ring *ring, const struct pipe_train *in)
{
    if (!in->n || in->stride > WG_PACKET_SIZE || in->stride < WG_TRANSPORT_SIZE ||
        in->n > RX_TRAIN_PACKETS * in->stride || !netaddr_equal(&in->addr, &ring->addr))
        return 0;
    unsigned count = 0;
    for (size_t off = 0; off < in->n; off += in->stride) {
        const uint8_t *pkt = in->buf + off;
        if (in->n - off < WG_TRANSPORT_SIZE || le32(pkt) != WG_MSG_TRANSPORT ||
            le32(pkt + WG_MSG_RECEIVER) != ring->receiver)
            return 0;
        count++;
    }
    return count;
}
void pipe_rx_set_key(struct pipe_rx_ring *ring, const uint8_t key[WG_KEY_SIZE])
{
    for (size_t i = 0; i < WG_KEY_SIZE / sizeof(uintptr_t); i++) {
        uintptr_t word;
        memcpy(&word, key + i * sizeof word, sizeof word);
        atomic_store_explicit(&ring->key[i], word, memory_order_relaxed);
    }
}
static void get_key(const struct pipe_rx_ring *ring, uint8_t key[WG_KEY_SIZE])
{
    for (size_t i = 0; i < WG_KEY_SIZE / sizeof(uintptr_t); i++) {
        uintptr_t word = atomic_load_explicit(&ring->key[i], memory_order_relaxed);
        memcpy(key + i * sizeof word, &word, sizeof word);
    }
}
/* Read the next train into e, returning 0 when told to stop or the socket failed. */
static int receive(struct pipe_rx_ring *ring, struct pipe_rx_entry *e)
{
    struct pollfd wait[] = {{ring->fd, POLLIN, 0}, {ring->interrupt, POLLIN, 0}};
    e->rxq_drops = -1;
    e->read_error = 0;
    while (!atomic_load(&ring->stop_read)) {
        ssize_t n = udp_batch_recv(ring->fd, e->data, sizeof e->data, &e->in.addr, &e->in.stride,
                                   UTS_HAS_CLIENTMETRICS ? &e->rxq_drops : NULL);
        if (n >= 0) {
            e->in.n = (size_t)n;
            return 1;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            e->read_error = errno;
            break;
        }
        int rc;
        do
            rc = poll(wait, 2, -1);
        while (rc < 0 && errno == EINTR);
        if (rc < 0)
            break;
        eventfd_t stale; /* an interrupt for an earlier stream, or this one's stop */
        if (wait[1].revents)
            (void)eventfd_read(ring->interrupt, &stale);
    }
    return 0;
}
/* Fill entries for one stream until it ends. Returns 0 when told to quit instead. */
static int read_stream(struct pipe_rx_ring *ring)
{
    for (;;) {
        struct pipe_rx_entry *e = &ring->entry[ring->head % PIPE_RX_DEPTH];
        bell_take(&e->space);
        if (atomic_load(&ring->quit))
            return 0;
        int last = 0;
        if (ring->seed)
            ring->seed = 0;
        else
            last = !receive(ring, e);
        if (atomic_load(&ring->quit))
            return 0;
        e->in.buf = e->data;
        e->last = last;
        e->packets = last ? 0 : pipe_rx_classify(ring, &e->in);
        ring->head++;
        bell_ring(&e->ready);
        if (last)
            return 1;
    }
}
void *pipe_rx_read(void *lane)
{
    struct pipe_lane *l = lane;
    struct pipe_rx_ring *ring = l->ring;
    pthread_setname_np(pthread_self(), "uts-udp-recv");
    do
        bell_take(&ring->go);
    while (!atomic_load(&ring->quit) && read_stream(ring));
    if (ring->fd >= 0)
        close(ring->fd);
    pipe_lane_exit(l);
    return NULL;
}
/* Open e's packets with a copy of the ring's key, then wipe the copy and the cipher's. */
static void open_entry(EVP_CIPHER_CTX *cipher, const struct pipe_rx_ring *ring,
                       struct pipe_rx_entry *e)
{
    static const uint8_t no_key[WG_KEY_SIZE];
    e->ok = 0;
    if (!e->packets)
        return;
    struct wg_lease lease = {.receiver = ring->receiver};
    get_key(ring, lease.key);
    for (unsigned j = 0; j < e->packets; j++) {
        size_t off = j * e->in.stride;
        if (wg_lease_open(cipher, &lease, e->data + off, pipe_train_len(&e->in, off)))
            e->ok |= UINT64_C(1) << j;
    }
    crypto_wipe(lease.key, sizeof lease.key);
    (void)EVP_DecryptInit_ex2(cipher, NULL, no_key, NULL, NULL);
}
void *pipe_rx_open(void *lane)
{
    struct pipe_lane *l = lane;
    struct pipe_rx_ring *ring = l->ring;
    pthread_setname_np(pthread_self(), "uts-open");
    for (unsigned i = l->index;; i += ring->lanes) {
        struct pipe_rx_entry *e = &ring->entry[i % PIPE_RX_DEPTH];
        bell_take(&e->ready);
        if (atomic_load(&ring->quit))
            break;
        open_entry(l->cipher, ring, e);
        bell_ring(&e->opened);
        pipe_rx_notify(ring);
    }
    pipe_lane_exit(l);
    return NULL;
}

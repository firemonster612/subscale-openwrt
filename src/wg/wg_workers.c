/* The mechanism of the cipher helpers: start, claim, park, wake, send and join. The loop and
 * its helpers claim packet pairs from one transport group, and one helper may send a UDP batch
 * the loop lent it. wg_workers_policy.c decides how many helpers run. */
#define _GNU_SOURCE
#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "base/bell.h"
#include "base/thread.h"
#include "base/udp_batch.h"
#include "crypto/crypto.h"
#include "crypto/crypto_aead.h"
#include "wg/wg_lease.h"
#include "wg/wg_workers.h"
#include <errno.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
enum helper_state {
    IDLE,
    PARKED,
    READY,
    RUNNING,
    SEND,
    STOP
};
enum {
    HELPER_STACK = 65536,
    CLAIM_PACKETS = 2,
    JOIN_SPINS = 256 /* polls the loop makes before it yields while it joins */
};
/* One cache line each, so one helper's state changes do not stall its neighbour. */
struct cipher_helper {
    // NOLINTNEXTLINE(misc-include-cleaner) -- musl exposes pthread_t through pthread.h.
    _Alignas(64) pthread_t thread;
    _Atomic int state;
    unsigned spins; /* polls while idle before it parks; set before the thread starts */
    EVP_CIPHER_CTX *ctx;
};
/* What the loop shares with its helpers. The loop writes the group and the lent send before
 * it moves a helper to READY or SEND, and reads them only after the helper is IDLE again. */
static struct {
    struct cipher_helper helpers[WG_CRYPTO_WORKERS];
    unsigned live;
    struct wg_udp_send *sending;
    struct wg_group group;
    _Atomic unsigned next;
    struct wg_lease lease; /* the group's key and counters, its key wiped after the group */
} workers;

static void crypt_packet(EVP_CIPHER_CTX *ctx, unsigned i)
{
    struct wg_work *j = workers.group.jobs + i;
    if (workers.group.dir == WG_SEAL)
        j->n = (uint16_t)wg_lease_seal(ctx, &workers.lease, i, j->buf, j->n);
    else
        j->ok = (uint8_t)wg_lease_open(ctx, &workers.lease, j->buf, j->n);
}
static unsigned claim(EVP_CIPHER_CTX *ctx)
{
    unsigned done = 0, count = workers.group.count;
    for (;;) {
        unsigned i = atomic_fetch_add_explicit(&workers.next, CLAIM_PACKETS, memory_order_relaxed);
        if (i >= count)
            return done;
        unsigned end = i + CLAIM_PACKETS < count ? i + CLAIM_PACKETS : count;
        done += end - i;
        for (; i < end; i++)
            crypt_packet(ctx, i);
    }
}

/* Move h to state, waking it if it parked. */
static void signal_helper(struct cipher_helper *h, int state)
{
    if (atomic_exchange(&h->state, state) == PARKED)
        bell_wake(&h->state);
}
static void relax(void)
{
#if defined(__x86_64__)
    __asm__ volatile("pause");
#elif defined(__aarch64__)
    __asm__ volatile("yield");
#endif
}
static void wait_for(_Atomic int *state, int busy)
{
    for (unsigned spins = JOIN_SPINS; atomic_load(state) == busy;) {
        if (spins) {
            spins--;
            relax();
        } else
            (void)syscall(SYS_sched_yield);
    }
}
static void send_lent(struct wg_udp_send *s)
{
    int sent = udp_batch_send(s->fd, s->batch, 0);
    s->error = sent < 0 ? errno : 0;
    s->sent = sent;
}
static void *worker(void *arg)
{
    struct cipher_helper *h = arg;
    for (;;) {
        for (unsigned i = 0; i < h->spins && atomic_load(&h->state) == IDLE; i++)
            relax();
        int expected = IDLE;
        if (atomic_compare_exchange_strong(&h->state, &expected, PARKED)) {
            while (atomic_load(&h->state) == PARKED)
                bell_wait(&h->state, PARKED);
        }
        /* Only a finished job returns the helper to IDLE: the loop may have taken back a
         * READY it never ran, and may already have asked for the next job. */
        expected = READY;
        if (atomic_compare_exchange_strong(&h->state, &expected, RUNNING)) {
            (void)claim(h->ctx);
            atomic_store(&h->state, IDLE);
        } else if (expected == SEND) {
            send_lent(workers.sending);
            atomic_store(&h->state, IDLE);
        } else if (expected == STOP)
            return NULL;
    }
}
int wg_workers_send(struct wg_udp_send *job)
{
    if (!workers.live)
        return 0;
    workers.sending = job;
    signal_helper(workers.helpers, SEND);
    return 1;
}
void wg_workers_wait_send(void)
{
    if (!workers.sending)
        return;
    wait_for(&workers.helpers[0].state, SEND);
    workers.sending = NULL;
}
static int start(struct cipher_helper *h, unsigned spins)
{
    h->ctx = crypto_aead_new();
    h->spins = spins;
    atomic_store(&h->state, IDLE);
    int rc = !h->ctx || thread_start(&h->thread, HELPER_STACK, worker, h);
    if (rc)
        EVP_CIPHER_CTX_free(h->ctx);
    return rc;
}
unsigned wg_workers_start(unsigned want, unsigned spins)
{
    if (want > WG_CRYPTO_WORKERS)
        want = WG_CRYPTO_WORKERS;
    while (workers.live < want && !start(workers.helpers + workers.live, spins))
        workers.live++;
    return workers.live;
}
unsigned wg_workers_live(void)
{
    return workers.live;
}
void wg_bulk_drain(void)
{
    wg_workers_wait_send();
    while (workers.live) {
        struct cipher_helper *h = workers.helpers + --workers.live;
        signal_helper(h, STOP);
        pthread_join(h->thread, NULL);
        EVP_CIPHER_CTX_free(h->ctx);
    }
}
unsigned wg_crypt_group(const struct wg_group *g)
{
    wg_workers_wait_send();
    workers.group = *g;
    workers.group.key = NULL;
    workers.lease.receiver = g->receiver;
    workers.lease.counter = g->first;
    memcpy(workers.lease.key, g->key, sizeof workers.lease.key);
    atomic_store_explicit(&workers.next, 0, memory_order_relaxed);
    for (unsigned i = 0; i < workers.live; i++)
        signal_helper(workers.helpers + i, READY);
    unsigned own = claim(crypto_aead_context());
    for (unsigned i = 0; i < workers.live; i++) {
        struct cipher_helper *h = workers.helpers + i;
        int expected = READY;
        if (!atomic_compare_exchange_strong(&h->state, &expected, IDLE))
            wait_for(&h->state, RUNNING);
    }
    crypto_wipe(workers.lease.key, sizeof workers.lease.key);
    return own;
}
#endif

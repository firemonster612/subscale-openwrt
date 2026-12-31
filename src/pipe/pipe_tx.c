/* The send ring on the loop: fill and publish entries, retire them in order, report send
 * errors once no retire is running, and start and stop its threads. */
#define _GNU_SOURCE
#include "base/bell.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/pages.h"
#include "base/udp_batch.h"
#include "crypto/crypto.h"
#include "magic/magicsock.h"
#include "pipe/pipe.h"
#include "pipe/pipe_ring.h"
#include "wg/wg.h"
#include "wg/wg_bulk.h"
#include "wg/wg_lease.h"
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

static void idle(struct loop_timer *timer);
static void report(struct loop_timer *timer);
/* A send error to report to magicsock. */
struct failure {
    struct magic_pipe_target to;
    int error;
};
/* head: the entry being filled or next to fill; tail: the oldest not yet retired. */
static struct {
    struct pipe_tx_ring ring;
    struct pipe_crew crew;
    unsigned head, tail;
    int running, staging;
    struct failure failed[PIPE_TX_DEPTH];
    unsigned failures;
    struct loop_timer report;
    int original[NETADDR_SLOTS], interrupt_open;
} tx; /* zeroed, so the ring is .bss */

void pipe_tx_close_sockets(struct pipe_tx_ring *ring)
{
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
        if (ring->socket[slot] >= 0)
            close(ring->socket[slot]);
        ring->socket[slot] = -1;
    }
}
static void close_interrupt(void)
{
    if (tx.interrupt_open) {
        close(tx.ring.interrupt);
        tx.interrupt_open = 0;
    }
}
static int tx_busy(void)
{
    if (tx.running || !pipe_crew_settled(&tx.crew))
        return 1;
    close_interrupt();
    return 0;
}
/* The ring's pages go back to Linux once its threads have exited. */
static struct pages_idle tx_pages = {
    .memory = tx.ring.entry, .len = sizeof tx.ring.entry, .busy = tx_busy};

static void report(struct loop_timer *timer)
{
    (void)timer;
    for (unsigned i = 0; i < tx.failures; i++)
        magic_pipe_failed(&tx.failed[i].to, tx.failed[i].error);
    tx.failures = 0;
}
/* Keep e's error for report, one per peer and address. */
static void note_failure(const struct pipe_tx_entry *e)
{
    unsigned i = 0;
    while (i < tx.failures &&
           !(key_node_equal(&tx.failed[i].to.peer, &e->to.peer) &&
             netaddr_equal(&tx.failed[i].to.addr, &e->to.addr)))
        i++;
    if (i == PIPE_TX_DEPTH)
        return;
    tx.failures += i == tx.failures;
    tx.failed[i] = (struct failure){e->to, e->error};
    tx.report.cb = report;
    loop_timer_set(&tx.report, 0);
}
/* Retire the oldest entry: count it, and keep its error for report. 0 when the sender did not
 * finish it within PIPE_GROUP_MS. */
static int retire(unsigned ms)
{
    struct pipe_tx_entry *e = &tx.ring.entry[tx.tail % PIPE_TX_DEPTH];
    if (ms ? !bell_take_within(&e->sent, ms) : atomic_load(&e->sent) != 1)
        return 0;
    if (!ms)
        bell_take(&e->sent);
    pipe_enter(PIPE_RETIRE);
    tx.tail++;
    int error = e->error;
    if (!error && e->successful < e->count)
        error = ECANCELED;
    magic_pipe_sent(&e->to, e->count, e->successful, e->bytes, error);
    if (e->error)
        note_failure(e);
    if (e->gso_failed)
        magic_pipe_disable_gso(&e->to);
    pipe_leave(PIPE_RETIRE);
    return 1;
}
void pipe_publish(void)
{
    if (tx.staging) {
        struct pipe_tx_entry *e = &tx.ring.entry[tx.head++ % PIPE_TX_DEPTH];
        tx.staging = 0;
        bell_ring(&e->plain);
    }
}
static void interrupt_sender(void)
{
    while (eventfd_write(tx.ring.interrupt, 1) < 0 && errno == EINTR)
        ;
}
/* Stop the threads, which finish no more entries, and forget the entries in flight unless the
 * sender is stranded with them. */
static void stop_threads(void)
{
    loop_timer_stop(&tx.crew.idle);
    atomic_store(&tx.ring.stop, 1);
    interrupt_sender();
    for (unsigned i = 0; i < PIPE_TX_DEPTH; i++) {
        struct pipe_tx_entry *e = &tx.ring.entry[i];
        if (atomic_exchange(&e->key_pending, 0))
            crypto_wipe(e->lease.key, sizeof e->lease.key);
        bell_ring(&e->plain);
        bell_ring(&e->sealed);
    }
    (void)pipe_crew_join_lanes(&tx.crew);
    if (pipe_crew_join_ordered(&tx.crew))
        close_interrupt();
    tx.head = tx.tail = 0;
    tx.staging = tx.running = 0;
}
/* A thread missed its deadline: drop what is in flight and send without the pipeline until
 * its threads have exited. The pages stay until the idle timer, since pipe_send's caller may
 * still copy its run out of a pipe_tx_slot. */
static void abandon(void)
{
    log_printf("pipeline: a send group took over %u ms; sending without the pipeline",
               (unsigned)PIPE_GROUP_MS);
    stop_threads();
}
enum {
    PIPE_SOCKET_GRACE_MS = 1 /* let a busy socket clear without yielding a full TUN callback */
};
/* Wait up to one deadline for the requested entries. The sender's poll transitions distinguish
 * socket backpressure from a stall. */
static int wait_through(unsigned end)
{
    uint64_t deadline = 0;
    unsigned first = tx.tail;
    while (tx.tail != end) {
        if (retire(0))
            continue;
        unsigned activity = atomic_load_explicit(&tx.ring.activity, memory_order_relaxed);
        uint64_t now = loop_now();
        if (!deadline)
            deadline = now + (activity & 1 ? PIPE_SOCKET_GRACE_MS : PIPE_GROUP_MS);
        if (now >= deadline)
            return 0;
        if (retire((unsigned)(deadline - now)))
            continue;
        if ((activity & 1) || tx.tail != first ||
            activity != atomic_load_explicit(&tx.ring.activity, memory_order_relaxed))
            return 0;
        abandon();
        break;
    }
    return 1;
}
int pipe_tx_room(unsigned count)
{
    unsigned room = PIPE_TX_DEPTH - (tx.head - tx.tail) - (unsigned)tx.staging;
    if (room >= count)
        return 1;
    unsigned needed = count - room;
    if (tx.head - tx.tail < needed)
        pipe_publish();
    return wait_through(tx.tail + needed);
}
int pipe_tx_ready(const struct node_public *peer, const struct netaddr *addr)
{
    unsigned end = tx.head + (unsigned)tx.staging;
    while (end != tx.tail) {
        const struct magic_pipe_target *to = &tx.ring.entry[(end - 1) % PIPE_TX_DEPTH].to;
        if (peer ? key_node_equal(peer, &to->peer) : netaddr_equal(addr, &to->addr)) {
            if (tx.staging && end == tx.head + 1)
                pipe_publish();
            return wait_through(end);
        }
        end--;
    }
    return 1;
}
/* Finish queued sends without sleeping for socket space during a drain. */
void pipe_tx_drain(void)
{
    if (!tx.running)
        return;
    if (tx.staging || tx.head != tx.tail) {
        interrupt_sender();
        pipe_publish();
        while (tx.tail != tx.head)
            if (!retire(PIPE_GROUP_MS)) {
                abandon();
                return;
            }
        eventfd_t value;
        while (eventfd_read(tx.ring.interrupt, &value) < 0 && errno == EINTR)
            ;
    }
    pipe_tx_close_sockets(&tx.ring);
}
void pipe_tx_close(void)
{
    pipe_tx_drain();
    if (tx.running)
        stop_threads();
    if (pipe_crew_settled(&tx.crew))
        pages_idle_stop(&tx_pages);
}
static void idle(struct loop_timer *timer)
{
    (void)timer;
    if (!pipe_crew_idle(&tx.crew))
        return;
    pipe_publish();
    if (wait_through(tx.head))
        pipe_tx_close();
    else
        loop_timer_set(&tx.crew.idle, PIPE_IDLE_MS);
}
void pipe_tx_configure(unsigned lanes)
{
    tx.crew.lanes = lanes < PIPE_LANES ? lanes : PIPE_LANES;
}
int pipe_sending(void)
{
    return tx.running;
}
int pipe_enabled(void)
{
    return tx.crew.lanes != 0;
}
int pipe_tx_holds(int fd)
{
    if (!tx.running)
        return 0;
    for (unsigned i = tx.tail; i != tx.head + (unsigned)tx.staging; i++)
        if (tx.ring.entry[i % PIPE_TX_DEPTH].to.fd == fd)
            return 1;
    return 0;
}
uint8_t *pipe_tx_slot(unsigned k)
{
    if (!tx.running || (!tx.staging && tx.head - tx.tail == PIPE_TX_DEPTH))
        return NULL;
    struct pipe_tx_entry *e = &tx.ring.entry[tx.head % PIPE_TX_DEPTH];
    unsigned j = (tx.staging ? e->count : 0) + k;
    return j < PIPE_TX_GROUP ? e->packets[j] : NULL;
}
static int start(void)
{
    if (!pipe_crew_settled(&tx.crew))
        return 0;
    close_interrupt();
    tx.ring.interrupt = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (tx.ring.interrupt < 0)
        return 0;
    tx.interrupt_open = 1;
    tx.head = tx.tail = 0;
    tx.running = 1;
    pages_idle_touch(&tx_pages);
    for (unsigned i = 0; i < PIPE_TX_DEPTH; i++) {
        struct pipe_tx_entry *e = &tx.ring.entry[i];
        atomic_init(&e->plain, 0);
        atomic_init(&e->sealed, 0);
        atomic_init(&e->sent, 0);
        atomic_init(&e->key_pending, 0);
    }
    for (enum netaddr_slot slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++)
        tx.ring.socket[slot] = -1;
    tx.ring.lanes = tx.crew.lanes;
    atomic_store(&tx.ring.stop, 0);
    atomic_store(&tx.ring.activity, 0);
    tx.crew.idle.cb = idle;
    if (pipe_crew_start(&tx.crew, &tx.ring, pipe_tx_seal, pipe_tx_send))
        return 1;
    stop_threads();
    tx.crew.lanes = 0;
    return 0;
}
static int send_socket(const struct magic_pipe_target *to)
{
    enum netaddr_slot slot = netaddr_slot(to->addr.family);
    int *fd = &tx.ring.socket[slot];
    if (*fd < 0) {
        *fd = fcntl(to->fd, F_DUPFD_CLOEXEC, 0);
        tx.original[slot] = to->fd;
        tx.ring.gso_disabled[slot] = 0;
    }
    return tx.original[slot] == to->fd ? *fd : -1;
}
/* The entry the run goes in: the one being filled when the run continues it, else a new one,
 * retiring the oldest when the ring is full. NULL while it is still waiting or after a stall. */
static struct pipe_tx_entry *entry_for(const struct wg_lease *l, unsigned count,
                                       const struct magic_pipe_target *to)
{
    struct pipe_tx_entry *e = &tx.ring.entry[tx.head % PIPE_TX_DEPTH];
    if (tx.staging &&
        (e->count + count > PIPE_TX_GROUP || e->lease.counter + e->count != l->counter ||
         e->lease.receiver != l->receiver || e->to.fd != to->fd ||
         !key_node_equal(&e->to.peer, &to->peer) || !netaddr_equal(&e->to.addr, &to->addr)))
        pipe_publish();
    if (tx.staging)
        return e;
    if (!pipe_tx_room(1) || !tx.running)
        return NULL;
    int fd = send_socket(to);
    if (fd < 0)
        return NULL;
    e = &tx.ring.entry[tx.head % PIPE_TX_DEPTH];
    e->fd = fd;
    e->lease = *l;
    atomic_store(&e->key_pending, 1);
    e->count = 0;
    e->to = *to;
    e->bytes = e->successful = 0;
    e->error = e->gso_failed = 0;
    tx.staging = 1;
    return e;
}
int pipe_send(struct wg *w, struct wg_peer *p, struct wg_work *jobs, unsigned count,
              const struct magic_pipe_target *to)
{
    struct wg_send_offer o;
    if (!count || count > UDP_BATCH_DGRAMS || count > PIPE_TX_GROUP ||
        (!tx.running && (count < WG_BULK_MIN_PACKETS || jobs[0].n < WG_BULK_MIN_BYTES)) ||
        !wg_lease_offer(w, p, count, &o))
        return 0;
    struct pipe_tx_entry *e = tx.running || start() ? entry_for(&o.lease, count, to) : NULL;
    crypto_wipe(o.lease.key, sizeof o.lease.key);
    if (!e)
        return 0;
    wg_lease_reserve(w, &o, jobs, count);
    for (unsigned i = 0; i < count; i++) {
        unsigned j = e->count++;
        e->len[j] = jobs[i].n;
        if (jobs[i].buf != e->packets[j])
            memcpy(e->packets[j] + WG_HEADER_SIZE, jobs[i].buf + WG_HEADER_SIZE, jobs[i].n);
    }
    tx.crew.used = loop_now();
    if (e->count == PIPE_TX_GROUP)
        pipe_publish();
    return 1;
}

/* The receive ring on the loop: start the ring's threads, start a stream on a peer's UDP socket,
 * hand what the lanes opened to WireGuard in ring order, end the stream, and stop the threads
 * once the pipeline idles. */
#define _GNU_SOURCE
#include "base/bell.h"
#include "base/bytes.h"
#include "base/feature.h"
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

enum {
    DELIVERY_BUDGET = 8 /* entries one dispatch hands over before yielding */
};
/* NONE: no stream. READING: the reader has the socket. ENDING: the reader left the socket for
 * good; the entries up to its last one are still to hand over. */
enum rx_stream {
    STREAM_NONE,
    STREAM_READING,
    STREAM_ENDING
};
static void dispatch(struct loop_fd *f, uint32_t events);
static void idle(struct loop_timer *timer);
/* The threads, if up, and the stream, if any. Entries before tail were handed over; those before
 * seen are known opened, and marked says one of them was the stream's last. While handing, a
 * stream that ends only stops reading, and the hand-over that is running delivers the rest.
 * parked: the last crew's eventfds stay open for a stranded thread until the next one starts. */
static struct {
    struct pipe_rx_ring ring;
    struct pipe_crew crew;
    unsigned lanes; /* configured */
    struct pipe_host host;
    struct pipe_host stream_host; /* the stream's, for a dispatch that outlives a stop */
    struct wg_lease lease;        /* the stream's, for checking what the lanes opened */
    struct loop_fd ready;         /* the loop's watch of ring.ready */
    struct loop_fd *socket;       /* lent by magicsock while reading */
    unsigned tail, seen, first;   /* first: the entry holding the stream's first train */
    uint32_t next_receiver;       /* switch at the reader's end marker, 0 for none */
    enum rx_stream stream;
    int crew_up, marked, handing, watching, parked;
} rx; /* zeroed, so the ring is .bss */
static int rx_held(void)
{
    return rx.stream != STREAM_NONE || rx.crew_up || !pipe_crew_settled(&rx.crew);
}
/* The ring's pages go back to Linux when idling or configuration stops the threads, else
 * PAGES_DISCARD_IDLE_MS after they stop. */
static struct pages_idle rx_pages = {
    .memory = rx.ring.entry, .len = sizeof rx.ring.entry, .busy = rx_held};

static struct pipe_rx_entry *entry(unsigned index)
{
    return &rx.ring.entry[index % PIPE_RX_DEPTH];
}
static void wipe_ring_key(void)
{
    static const uint8_t no_key[WG_KEY_SIZE];
    pipe_rx_set_key(&rx.ring, no_key);
}
/* Note entry seen as opened, waiting up to ms for it. Returns whether it is. */
static int see(unsigned ms)
{
    struct pipe_rx_entry *e = entry(rx.seen);
    if (!rx.crew_up)
        return 0;
    if (ms ? !bell_take_within(&e->opened, ms) : atomic_load(&e->opened) != 1)
        return 0;
    if (!ms)
        bell_take(&e->opened);
    if (UTS_HAS_CLIENTMETRICS && rx.seen != rx.first && (e->read_error || e->rxq_drops >= 0))
        magic_udp_rx_metrics(rx.ring.addr.family, e->rxq_drops, e->read_error);
    rx.seen++;
    rx.marked |= e->last;
    return 1;
}
static void close_events(void)
{
    if (rx.ring.ready >= 0)
        close(rx.ring.ready);
    if (rx.ring.interrupt >= 0)
        close(rx.ring.interrupt);
    rx.ring.ready = rx.ring.interrupt = -1;
    rx.parked = 0;
}
/* Stop watching the crew's eventfds and close them, or park them while a stranded thread may
 * still use them. */
static void end_events(void)
{
    if (rx.watching)
        loop_del(&rx.ready);
    rx.watching = 0;
    rx.parked = !pipe_crew_settled(&rx.crew);
    if (!rx.parked)
        close_events();
}
/* Tell every thread to quit and join them, leaving those that miss their deadline stranded.
 * Nothing past seen opens after this. */
static void crew_stop(void)
{
    if (!rx.crew_up)
        return;
    struct pipe_rx_ring *ring = &rx.ring;
    atomic_store(&ring->quit, 1);
    atomic_store(&ring->stop_read, 1);
    pipe_rx_signal(ring->interrupt);
    bell_ring(&ring->go);
    for (unsigned i = 0; i < PIPE_RX_DEPTH; i++) {
        bell_ring(&ring->entry[i].space);
        bell_ring(&ring->entry[i].ready);
    }
    (void)pipe_crew_join_ordered(&rx.crew);
    (void)pipe_crew_join_lanes(&rx.crew);
    loop_timer_stop(&rx.crew.idle);
    end_events();
    rx.crew_up = 0;
}
/* Reset the ring and start its threads, waiting for a stream. */
static int crew_start(void)
{
    struct pipe_rx_ring *ring = &rx.ring;
    if (rx.parked)
        close_events();
    rx.tail = rx.seen = 0;
    ring->head = 0;
    ring->lanes = rx.lanes;
    ring->seed = 0;
    ring->fd = -1;
    atomic_init(&ring->go, 0);
    atomic_init(&ring->stop_read, 0);
    atomic_init(&ring->quit, 0);
    atomic_init(&ring->notified, 0);
    for (unsigned i = 0; i < PIPE_RX_DEPTH; i++) {
        atomic_init(&ring->entry[i].space, 1);
        atomic_init(&ring->entry[i].ready, 0);
        atomic_init(&ring->entry[i].opened, 0);
    }
    ring->ready = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ring->interrupt = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    rx.ready = (struct loop_fd){.fd = ring->ready, .events = EPOLLIN, .cb = dispatch};
    if (ring->ready < 0 || ring->interrupt < 0 || loop_add(&rx.ready)) {
        close_events();
        return 0;
    }
    rx.watching = 1;
    rx.crew.lanes = rx.lanes;
    rx.crew.used = loop_now();
    rx.crew.idle.cb = idle;
    rx.crew_up = 1;
    if (pipe_crew_start(&rx.crew, ring, pipe_rx_open, pipe_rx_read))
        return 1;
    crew_stop();
    return 0;
}
/* Give up on the threads after a missed deadline: the stream ends at seen. */
static void abandon(void)
{
    wipe_ring_key();
    crew_stop();
    if (rx.stream == STREAM_READING)
        magic_pipe_give_back(rx.socket);
    rx.stream = STREAM_ENDING;
}
static void request_end(void)
{
    atomic_store(&rx.ring.stop_read, 1);
    pipe_rx_signal(rx.ring.interrupt);
}
/* Check after fallback: the first authenticated packet may have promoted the responder's
 * next keypair. Only a current key of the stream's peer can take over reading. */
static void notice_rekey(const struct pipe_train *in)
{
    if (rx.stream != STREAM_READING || rx.next_receiver || !netaddr_equal(&in->addr, &rx.ring.addr))
        return;
    struct wg *w = rx.stream_host.wg;
    const struct wg_peer *peer = wg_lookup_index(w, rx.lease.receiver);
    if (!peer)
        return;
    for (size_t off = 0; off < in->n; off += in->stride) {
        const uint8_t *pkt = in->buf + off;
        if (pipe_train_len(in, off) < WG_TRANSPORT_SIZE || le32(pkt) != WG_MSG_TRANSPORT)
            continue;
        uint32_t receiver = le32(pkt + WG_MSG_RECEIVER);
        if (receiver != rx.lease.receiver && wg_lease_receive(w, receiver, NULL) == peer) {
            rx.next_receiver = receiver;
            request_end();
            return;
        }
    }
}
/* Hand entry tail over and give it back to the reader. With deliver 0, drop it instead. */
static void hand_over(int deliver)
{
    unsigned index = rx.tail++;
    struct pipe_rx_entry *e = entry(index);
    if (deliver && e->packets) {
        if (index != rx.first) /* magicsock counted the train that started the stream */
            magic_pipe_count(&e->in.addr, e->packets, e->in.n);
        rx.crew.used = loop_now();
        const struct wg_endpoint *ep = rx.stream_host.endpoint(&rx.ring.addr);
        for (unsigned j = 0; j < e->packets; j++) {
            size_t off = j * e->in.stride;
            if (e->ok & (UINT64_C(1) << j))
                (void)wg_lease_input(rx.stream_host.wg, &rx.lease, e->data + off,
                                     pipe_train_len(&e->in, off), ep);
        }
    } else if (deliver && !e->last) {
        magic_pipe_fallback(&e->in.addr, e->in.buf, e->in.n, e->in.stride);
        notice_rekey(&e->in);
    }
    bell_ring(&e->space);
}
static int handed_all(void)
{
    return rx.stream == STREAM_ENDING && rx.tail == rx.seen && (rx.marked || !rx.crew_up);
}
/* Every entry of the stream was handed over: wipe its keys. */
static void finish(void)
{
    if (rx.crew_up) {
        close(rx.ring.fd);
        rx.ring.fd = -1;
    }
    wipe_ring_key();
    crypto_wipe(&rx.lease, sizeof rx.lease);
    rx.stream = STREAM_NONE;
    rx.next_receiver = 0;
    rx.crew.used = loop_now();
}
/* Make the reader leave the socket for good and give the socket back. The reader has left once
 * its last entry opened, or once every entry did, as it then waits for space and stops. */
static void stop_reading(void)
{
    request_end();
    while (!rx.marked && rx.seen != rx.tail + PIPE_RX_DEPTH)
        if (!see(PIPE_GROUP_MS)) {
            abandon();
            return;
        }
    magic_pipe_give_back(rx.socket);
    rx.stream = STREAM_ENDING;
}
/* End the stream. Outside a hand-over, hand the rest over too, delivering it with deliver. */
static void end_stream(int deliver)
{
    if (rx.stream == STREAM_READING)
        stop_reading();
    if (rx.stream == STREAM_NONE || rx.handing)
        return;
    pipe_enter(PIPE_STREAM_END);
    rx.handing = 1;
    while (!handed_all()) {
        if (rx.tail == rx.seen && !see(PIPE_GROUP_MS))
            abandon();
        else
            hand_over(deliver);
    }
    rx.handing = 0;
    finish();
    pipe_leave(PIPE_STREAM_END);
}
void pipe_rx_close(void)
{
    end_stream(1);
}
void pipe_rx_forget(uint32_t local)
{
    if (rx.stream != STREAM_NONE && rx.lease.receiver == local)
        end_stream(0);
}
int pipe_rx_holds(int fd)
{
    return rx.stream == STREAM_READING && rx.socket->fd == fd;
}
static void resume_reading(void)
{
    rx.ring.receiver = rx.lease.receiver;
    pipe_rx_set_key(&rx.ring, rx.lease.key);
    rx.next_receiver = 0;
    rx.marked = 0;
    rx.crew.used = loop_now();
    atomic_store(&rx.ring.stop_read, 0);
    bell_ring(&rx.ring.go);
}
/* All entries up to and including the marker have been handed over. The reader and lanes
 * can now use the new key with the same socket, and late packets still go through fallback. */
static int resume_with_new_key(void)
{
    if (!rx.next_receiver)
        return 0;
    struct wg *w = rx.stream_host.wg;
    const struct wg_peer *peer = wg_lookup_index(w, rx.lease.receiver);
    if (!peer || wg_lookup_index(w, rx.next_receiver) != peer ||
        !magic_pipe_direct(peer, &rx.ring.addr) ||
        !wg_lease_receive(w, rx.next_receiver, &rx.lease))
        return 0;
    resume_reading();
    return 1;
}
static void dispatch(struct loop_fd *f, uint32_t events)
{
    (void)events;
    eventfd_t value;
    while (eventfd_read(f->fd, &value) < 0 && errno == EINTR)
        ;
    atomic_store(&rx.ring.notified, 0);
    if (rx.stream_host.tick)
        rx.stream_host.tick();
    rx.handing = 1;
    for (unsigned i = 0; i < DELIVERY_BUDGET && (rx.tail != rx.seen || see(0)); i++)
        hand_over(1);
    rx.handing = 0;
    /* The socket failed, or the threads are gone and no dispatch follows: end it here. */
    if ((rx.stream == STREAM_READING && rx.marked && !resume_with_new_key()) ||
        (rx.stream == STREAM_ENDING && !rx.crew_up))
        end_stream(1);
    else if (handed_all())
        finish();
    if (rx.stream_host.changed)
        rx.stream_host.changed();
    if (rx.crew_up && (rx.tail != rx.seen || atomic_load(&entry(rx.seen)->opened) == 1))
        pipe_rx_notify(&rx.ring);
}
/* Once PIPE_IDLE_MS passed with no packet for the stream, end it; once as long passed with no
 * stream, stop the threads and give the ring's pages back. */
static void idle(struct loop_timer *timer)
{
    (void)timer;
    if (!pipe_crew_idle(&rx.crew))
        return;
    if (rx.stream == STREAM_NONE) {
        crew_stop();
        if (!rx_held())
            pages_idle_stop(&rx_pages);
        return;
    }
    end_stream(1);
    if (rx.crew_up)
        loop_timer_set(&rx.crew.idle, PIPE_IDLE_MS);
}
void pipe_rx_configure(unsigned lanes, const struct pipe_host *host)
{
    rx.lanes = lanes < PIPE_LANES ? lanes : PIPE_LANES;
    if (host)
        rx.host = *host;
    if (rx.lanes)
        return;
    end_stream(1);
    crew_stop();
    if (!rx_held())
        pages_idle_stop(&rx_pages);
}
/* Whether a stream may start: none is running, and no stranded thread may read the ring. */
static int ring_free(void)
{
    return rx.stream == STREAM_NONE && (rx.crew_up || pipe_crew_settled(&rx.crew));
}
/* Start the stream with the train first, the reader's next entry. */
static void start_stream(const struct pipe_train *first, struct loop_fd *socket)
{
    struct pipe_rx_ring *ring = &rx.ring;
    struct pipe_rx_entry *seed = entry(rx.tail);
    seed->in = (struct pipe_train){first->addr, seed->data, first->n, first->stride};
    memcpy(seed->data, first->buf, first->n);
    ring->seed = 1;
    rx.first = rx.tail;
    rx.socket = socket;
    rx.stream_host = rx.host;
    rx.stream = STREAM_READING;
    pages_idle_touch(&rx_pages);
    resume_reading();
}
int pipe_receive(const struct netaddr *from, const uint8_t *buf, size_t n, size_t stride)
{
    struct loop_fd *socket = magic_pipe_watch(from);
    if (!rx.lanes || socket->fd < 0 || stride < WG_BULK_MIN_BYTES ||
        n / stride < WG_BULK_MIN_PACKETS || n > UDP_BATCH_TRAIN || le32(buf) != WG_MSG_TRANSPORT ||
        !ring_free())
        return 0;
    struct wg_peer *p = wg_lease_receive(rx.host.wg, le32(buf + WG_MSG_RECEIVER), &rx.lease);
    if (!p)
        return 0;
    struct pipe_train first = {*from, (uint8_t *)buf, n, stride};
    rx.ring.addr = *from;
    rx.ring.receiver = rx.lease.receiver;
    if (!magic_pipe_direct(p, from) || !pipe_rx_classify(&rx.ring, &first) ||
        (!rx.crew_up && !crew_start())) {
        crypto_wipe(&rx.lease, sizeof rx.lease);
        return 0;
    }
    int fd = fcntl(socket->fd, F_DUPFD_CLOEXEC, 0);
    if (fd < 0 || magic_pipe_lend(socket)) {
        if (fd >= 0)
            close(fd);
        crypto_wipe(&rx.lease, sizeof rx.lease);
        return 0;
    }
    rx.ring.fd = fd;
    start_stream(&first, socket);
    return 1;
}

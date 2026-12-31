/* The IPN bus's per-watcher queues over one store of serialized bodies: a ring of
 * LOCALAPI_BUS_STORE_BYTES in a memfd, so pending notifications live in the page cache
 * rather than the daemon's heap. A body stays while a queue holds it; the store's oldest byte
 * is the oldest body at the front of a queue. */
#define _GNU_SOURCE
#include "localapi/localapi_bus_queue.h"
#include "crypto/crypto.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    QUEUE_SLOTS = LOCALAPI_BUS_QUEUE_LEN + 1, /* the pending ones and the one being sent */
    STAGE_BYTES = 4096
};
_Static_assert(!(LOCALAPI_BUS_STORE_BYTES & (LOCALAPI_BUS_STORE_BYTES - 1)),
               "the store holds the end of a byte stream that wraps at 2^32");

/* A serialized notification, by its offsets in the stream of bytes ever stored. */
struct bus_body {
    uint32_t start, len;
};

/* A watcher's bodies, oldest first, and how much of the first it has read. */
struct bus_watcher {
    struct bus_body bodies[QUEUE_SLOTS];
    uint32_t offset, hold_max;
    uint8_t front, count, open, lag;
};

/* A notification being sent: its writer, and the bodies it stored so far, for watchers
 * given the same bytes. */
struct bus_send {
    localapi_bus_writer *write;
    const void *ctx;
    unsigned shared_count;
    struct {
        struct bus_body body;
        uint8_t digest[16];
    } shared[LOCALAPI_CONNS_MAX];
};

static struct {
    uint32_t tail;  /* where the next body starts */
    uint32_t round; /* where the notification being sent started: its bodies stay */
    uint8_t sending;
    struct bus_watcher watchers[LOCALAPI_CONNS_MAX];
} bus_queue;
static int bus_queue_fd = -1;

static int store_io(uint32_t at, char *buf, size_t n, int write)
{
    while (n) {
        size_t off = at % LOCALAPI_BUS_STORE_BYTES;
        size_t part = LOCALAPI_BUS_STORE_BYTES - off < n ? LOCALAPI_BUS_STORE_BYTES - off : n;
        ssize_t done = write ? pwrite(bus_queue_fd, buf, part, (off_t)off)
                             : pread(bus_queue_fd, buf, part, (off_t)off);
        if (done <= 0)
            return -1;
        at += (uint32_t)done;
        buf += done;
        n -= (size_t)done;
    }
    return 0;
}

/* Where the oldest byte anything still needs starts. */
static uint32_t oldest(void)
{
    uint32_t start = bus_queue.round;
    for (unsigned i = 0; i < LOCALAPI_CONNS_MAX; i++) {
        const struct bus_watcher *w = &bus_queue.watchers[i];
        if (w->count && bus_queue.tail - w->bodies[w->front].start > bus_queue.tail - start)
            start = w->bodies[w->front].start;
    }
    return start;
}

/* Starts the store over once nothing is pending, giving its pages back. */
static void reclaim(void)
{
    for (unsigned i = 0; i < LOCALAPI_CONNS_MAX; i++)
        if (bus_queue.watchers[i].count)
            return;
    if (bus_queue.tail) {
        bus_queue.tail = bus_queue.round = 0;
        (void)ftruncate(bus_queue_fd, 0);
    }
}

/* Stops w receiving: what it has pending goes, except the rest of the line it is sending
 * unless that is torn too. */
static void fall_behind(struct bus_watcher *w, enum localapi_bus_lag lag)
{
    w->count = lag == LOCALAPI_BUS_BEHIND && w->offset;
    if (!w->count)
        w->offset = 0;
    if (lag > w->lag)
        w->lag = (uint8_t)lag;
}

/* Frees the oldest body by making the watchers that hold it fall behind; -1 when only the
 * notification being sent is left. */
static int evict_oldest(void)
{
    uint32_t start = oldest();
    if (start == bus_queue.round)
        return -1;
    for (unsigned i = 0; i < LOCALAPI_CONNS_MAX; i++) {
        struct bus_watcher *w = &bus_queue.watchers[i];
        if (w->count && w->bodies[w->front].start == start)
            fall_behind(w, w->offset ? LOCALAPI_BUS_TORN : LOCALAPI_BUS_BEHIND);
    }
    return 0;
}

/* Whether w's oldest body came before the notification being sent. */
static int holds_older(const struct bus_watcher *w)
{
    return w->count &&
        bus_queue.tail - w->bodies[w->front].start > bus_queue.tail - bus_queue.round;
}

/* Makes the watchers that would hold more than they may, once n more bytes are stored, fall
 * behind. They keep the line they are sending, so they end with the reference's last line.
 * The rest wait for the store to need room. */
static void limit_holders(size_t n)
{
    for (unsigned i = 0; i < LOCALAPI_CONNS_MAX; i++) {
        struct bus_watcher *w = &bus_queue.watchers[i];
        if (w->hold_max < LOCALAPI_BUS_STORE_BYTES && holds_older(w) &&
            bus_queue.tail - w->bodies[w->front].start + n > w->hold_max)
            fall_behind(w, LOCALAPI_BUS_BEHIND);
    }
}

/* A body being written: staged bytes and the hash of the whole. */
struct bus_sink {
    crypto_sha256_ctx hash;
    size_t staged;
    int failed;
    char stage[STAGE_BYTES];
};

static void flush(struct bus_sink *s)
{
    limit_holders(s->staged);
    while (!s->failed && bus_queue.tail - oldest() + s->staged > LOCALAPI_BUS_STORE_BYTES)
        s->failed = evict_oldest();
    if (!s->failed) {
        crypto_sha256_update(&s->hash, s->stage, s->staged);
        s->failed = store_io(bus_queue.tail, s->stage, s->staged, 1);
        bus_queue.tail += (uint32_t)s->staged;
    }
    s->staged = 0;
}

static void sink_write(void *ctx, const char *text, size_t n)
{
    struct bus_sink *s = ctx;
    for (size_t i = 0; i < n && !s->failed; i++) {
        if (s->staged == sizeof s->stage)
            flush(s);
        s->stage[s->staged++] = text[i];
    }
}

/* Stores what the notification is for watcher, or finds a body of it with the same bytes; -1
 * if there is no room. */
static int store(struct bus_send *send, int watcher, struct bus_body *out)
{
    struct bus_sink s = {0};
    out->start = bus_queue.tail;
    crypto_sha256_init(&s.hash);
    struct json_window window = {.write = sink_write, .ctx = &s};
    struct json_w w;
    json_w_window(&w, &window);
    send->write(&w, watcher, send->ctx);
    json_window_end(&window, JSON_WINDOW_NEWLINE);
    flush(&s);
    out->len = bus_queue.tail - out->start;
    if (w.overflow || s.failed) {
        bus_queue.tail = out->start;
        return -1;
    }
    uint8_t digest[32];
    crypto_sha256_final(&s.hash, digest);
    for (unsigned i = 0; i < send->shared_count; i++)
        if (send->shared[i].body.len == out->len &&
            !memcmp(send->shared[i].digest, digest, sizeof send->shared[i].digest)) {
            bus_queue.tail = out->start;
            *out = send->shared[i].body;
            return 0;
        }
    send->shared[send->shared_count].body = *out;
    memcpy(send->shared[send->shared_count++].digest, digest, sizeof send->shared[0].digest);
    return 0;
}

static void push(struct bus_send *send, int watcher)
{
    struct bus_watcher *w = &bus_queue.watchers[watcher];
    struct bus_body body;
    if (w->count - (w->offset != 0) >= LOCALAPI_BUS_QUEUE_LEN || store(send, watcher, &body) ||
        w->lag)
        fall_behind(w, LOCALAPI_BUS_BEHIND);
    else
        w->bodies[(w->front + w->count++) % QUEUE_SLOTS] = body;
}

void localapi_bus_queue_send(unsigned targets, localapi_bus_writer *write, const void *ctx)
{
    if (bus_queue.sending++) /* a writer sent a notification: the store is mid-body */
        abort();
    struct bus_send send = {.write = write, .ctx = ctx};
    for (int i = 0; i < LOCALAPI_CONNS_MAX; i++)
        if (targets >> i & 1 && bus_queue.watchers[i].open && !bus_queue.watchers[i].lag)
            push(&send, i);
    bus_queue.round = bus_queue.tail;
    reclaim();
    bus_queue.sending = 0;
}

size_t localapi_bus_queue_read(int watcher, char *out, size_t cap)
{
    struct bus_watcher *w = &bus_queue.watchers[watcher];
    if (!w->count)
        return 0;
    const struct bus_body *body = &w->bodies[w->front];
    size_t n = body->len - w->offset < cap ? body->len - w->offset : cap;
    if (store_io(body->start + w->offset, out, n, 0)) {
        fall_behind(w, LOCALAPI_BUS_TORN);
        return 0;
    }
    w->offset += (uint32_t)n;
    if (w->offset == body->len) {
        w->front = (uint8_t)((w->front + 1) % QUEUE_SLOTS);
        w->count--;
        w->offset = 0;
        reclaim();
    }
    return n;
}

enum localapi_bus_lag localapi_bus_queue_lag(int watcher)
{
    return (enum localapi_bus_lag)bus_queue.watchers[watcher].lag;
}

void localapi_bus_queue_restart(int watcher)
{
    struct bus_watcher *w = &bus_queue.watchers[watcher];
    fall_behind(w, LOCALAPI_BUS_BEHIND);
    w->lag = LOCALAPI_BUS_CURRENT;
    reclaim();
}

int localapi_bus_queue_open(uint32_t hold_max)
{
    if (bus_queue_fd < 0)
        bus_queue_fd = memfd_create("subscale-ipn-bus", MFD_CLOEXEC);
    for (int i = 0; bus_queue_fd >= 0 && i < LOCALAPI_CONNS_MAX; i++)
        if (!bus_queue.watchers[i].open) {
            bus_queue.watchers[i] = (struct bus_watcher){.hold_max = hold_max, .open = 1};
            return i;
        }
    return -1;
}

void localapi_bus_queue_close(int watcher)
{
    bus_queue.watchers[watcher] = (struct bus_watcher){0};
    reclaim();
    for (unsigned i = 0; i < LOCALAPI_CONNS_MAX; i++)
        if (bus_queue.watchers[i].open)
            return;
    close(bus_queue_fd);
    bus_queue_fd = -1;
}

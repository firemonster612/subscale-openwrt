/* Stream HTTP bodies between PeerAPI and a loopback Taildrive child with backpressure. */
#include "base/lit.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "peerapi/peerapi_drive.h"
#include "peerapi/peerapi_drive_internal.h"
#include "peerapi/peerapi_internal.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

int peerapi_drive_queue_push(struct drive_proxy_queue *q, const void *p, size_t n)
{
    if (n > sizeof q->data - q->used)
        return -1;
    memcpy(q->data + q->used, p, n);
    q->used += n;
    return 0;
}

int peerapi_drive_queue_header(void *ctx, const char *name, const char *value)
{
    struct drive_proxy_queue *q = ctx;
    return peerapi_drive_queue_push(q, name, strlen(name)) ||
        peerapi_drive_queue_push(q, LIT(": ")) ||
        peerapi_drive_queue_push(q, value, strlen(value)) ||
        peerapi_drive_queue_push(q, LIT("\r\n"));
}

static int flush(struct drive_proxy_queue *q, struct conn *stream, struct loop_timer *idle)
{
    while (q->sent < q->used) {
        ssize_t n = conn_write(stream, q->data + q->sent, q->used - q->sent);
        if (n <= 0)
            return n < 0 && errno == EAGAIN ? 0 : -1;
        q->sent += (size_t)n;
        loop_timer_set(idle, PEERAPI_IDLE_MS);
    }
    q->sent = q->used = q->body_at = 0;
    return 1;
}

static int frame(struct drive_proxy_queue *q, int done)
{
    size_t len = q->used - q->body_at;
    if (len) {
        size_t framed = http1_chunk_frame(q->data + q->body_at, len, sizeof q->data - q->body_at);
        if (!framed)
            return -1;
        q->used = q->body_at + framed;
    }
    return done ? peerapi_drive_queue_push(q, LIT("0\r\n\r\n")) : 0;
}

int peerapi_drive_io_uploaded(struct peerapi_drive *d, int result)
{
    if (result != HTTP1_MORE && result != HTTP1_DONE)
        return -1;
    d->upload_done = result == HTTP1_DONE;
    return d->peer->parser.chunked && frame(&d->upload, d->upload_done) ? -1 : 0;
}

static void response_line(void *ctx, const char *status)
{
    struct peerapi_drive *d = ctx;
    if (d->response.status >= 200) {
        struct drive_proxy_queue *q = &d->download;
        const char *version = d->peer->parser.minor ? "HTTP/1.1 " : "HTTP/1.0 ";
        (void)peerapi_drive_queue_push(q, version, strlen(version));
        if (peerapi_drive_queue_push(q, status, strlen(status)) ||
            peerapi_drive_queue_push(q, LIT("\r\n")))
            q->used = 0;
    }
}

static int response_header(void *ctx, const char *name, const char *value)
{
    struct peerapi_drive *d = ctx;
    if (d->response_header || http1_hop_header(name, "") || !strcmp(name, "transfer-encoding") ||
        !strcmp(name, "content-length") || !strcmp(name, "trailer"))
        return 0;
    return peerapi_drive_queue_header(&d->download, name, value);
}

static int response_head_done(void *ctx)
{
    struct peerapi_drive *d = ctx;
    struct drive_proxy_queue *q = &d->download;
    if (!q->used)
        return -1;
    const struct http1 *p = &d->response;
    struct http1_header h[3];
    size_t n = peerapi_security_headers(h, d->peer->browser, 0);
    for (size_t i = 0; i < n; i++)
        if (peerapi_drive_queue_header(q, h[i].name, h[i].value))
            return -1;
    d->chunked_response = (p->chunked || d->rewrite) && !p->no_body && p->status != 204 &&
        p->status != 304 && d->peer->parser.minor;
    int framing = d->rewrite
        ? (d->chunked_response && peerapi_drive_queue_header(q, "Transfer-Encoding", "chunked"))
        : ((!p->chunked || d->chunked_response) &&
           http1_write_framing(p, peerapi_drive_queue_header, q));
    if (framing || peerapi_drive_queue_push(q, LIT("Connection: close\r\n\r\n")) ||
        q->used > DRIVE_PROXY_HEAD)
        return -1;
    q->body_at = q->used;
    d->response_header = 1;
    return 0;
}

static int response_body(void *ctx, const uint8_t *data, size_t len)
{
    struct peerapi_drive *d = ctx;
    return d->rewrite ? peerapi_drive_href_body(d, data, len)
                      : peerapi_drive_queue_push(&d->download, data, len);
}

/* Each body byte restarts the idle timer, so a peer trickling one byte at a time could hold a
 * proxy slot forever. After a PEERAPI_IDLE_MS grace, the body must average
 * DRIVE_PROXY_MIN_RATE: holding a slot for t seconds costs about t KiB, and a real link
 * slower than 8 kbit/s cannot carry WebDAV anyway. */
static int too_slow(const struct peerapi_drive *d)
{
    uint64_t elapsed = loop_now() - d->upload_start;
    return elapsed > PEERAPI_IDLE_MS &&
        d->uploaded * 1000 < (elapsed - PEERAPI_IDLE_MS) * DRIVE_PROXY_MIN_RATE;
}

static int read_upload(struct peerapi_drive *d)
{
    uint8_t input[DRIVE_PROXY_IO];
    ssize_t n = conn_read(&d->peer->stream, input, sizeof input);
    if (n <= 0)
        return n < 0 && errno == EAGAIN ? 0 : -1;
    d->uploaded += (uint64_t)n;
    if (too_slow(d))
        return -1;
    size_t used;
    int result = http1_feed(&d->peer->parser, input, (size_t)n, &used);
    return peerapi_drive_io_uploaded(d, result) ? -1 : 1;
}

static int read_response(struct peerapi_drive *d)
{
    uint8_t input[DRIVE_PROXY_IO];
    size_t cap = d->rewrite ? peerapi_drive_href_read_size(d) : sizeof input;
    ssize_t n = conn_read(&d->child, input, cap);
    if (n < 0)
        return errno == EAGAIN ? 0 : -1;
    size_t used;
    int result = http1_feed(&d->response, input, (size_t)n, &used);
    if (result != HTTP1_MORE && result != HTTP1_DONE)
        return -1;
    d->response_done = result == HTTP1_DONE;
    if (d->response_done && d->rewrite && peerapi_drive_href_finish(d))
        return -1;
    peerapi_drive_cache_receive(d);
    if (d->response_header && d->chunked_response && frame(&d->download, d->response_done))
        return -1;
    return 1;
}

static void upstream_failed(struct peerapi_drive *d)
{
    if (d->response_started)
        peerapi_close(d->peer);
    else {
        struct peerapi_conn *c = d->peer;
        peerapi_drive_close(c);
        peerapi_reply(c, 502, NULL, "", 0);
    }
}

/* One turn moves at most sixteen reads in each direction before yielding the loop. */
static void pump(struct peerapi_drive *d)
{
    struct peerapi_conn *c = d->peer;
    if (!d->connected)
        return;
    for (unsigned step = 0; step < 16; step++) {
        int response = 0, upload = 0;
        int drained =
            d->response_header || d->interim ? flush(&d->download, &c->stream, &c->timer) : 1;
        if (drained < 0 || (drained && d->response_done)) {
            peerapi_close(c);
            return;
        }
        if (d->response_header)
            d->response_started = 1;
        if (drained) {
            d->interim = 0;
            response = read_response(d);
            if (response < 0) {
                upstream_failed(d);
                return;
            }
        }
        if (!d->response_header && !d->upload_failed) {
            drained = flush(&d->upload, &d->child, &c->timer);
            d->upload_failed = drained < 0;
            if (drained > 0 && !d->upload_done)
                upload = read_upload(d);
            if (upload < 0) {
                peerapi_close(c);
                return;
            }
        }
        if (d->upload_done && !d->upload.used && !d->interim && !d->response_header)
            loop_timer_stop(&c->timer);
        else if (response || upload)
            loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
        if (!response && !upload)
            return;
    }
    conn_wake(&c->stream);
}

static void front_ready(struct conn *stream, unsigned events)
{
    struct peerapi_conn *c = container_of(stream, struct peerapi_conn, stream);
    if ((events & CONN_HUP) && c->drive->upload_done && !c->drive->response_header) {
        peerapi_close(c);
        return;
    }
    pump(c->drive);
}

static void child_ready(struct conn *stream, unsigned events)
{
    (void)events;
    struct peerapi_drive *d = container_of(stream, struct peerapi_drive, child);
    d->connected = 1;
    pump(d);
}

void peerapi_drive_io_start(struct peerapi_drive *d)
{
    struct peerapi_conn *c = d->peer;
    http1_init(&d->response, response_header, response_body, d);
    d->response.no_body = c->head;
    d->response.status_line = response_line;
    d->response.headers_done = response_head_done;
    d->child.ready = child_ready;
    c->stream.ready = front_ready;
    d->upload_start = loop_now();
    loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
    if (d->interim)
        (void)peerapi_drive_queue_push(&d->download, LIT("HTTP/1.1 100 Continue\r\n\r\n"));
    conn_wake(&c->stream);
}

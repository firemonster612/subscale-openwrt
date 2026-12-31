/* Bounded, nonblocking LocalAPI-to-PeerAPI uploads with checksum resume.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "crypto/crypto.h"
#include "localapi/localapi_file_hashes.h"
#include "localapi/localapi_file_manifest.h"
#include "localapi/localapi_file_post.h"
#include "localapi/localapi_file_progress.h"
#include "localapi/localapi_file_request.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/http1.h"
#include "taildrop/taildrop.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

enum {
    FILE_PUT_CONNECT_MS = 30000,
    FILE_PUT_PROBE_MS = 10000,
    FILE_PUT_PATH_SIZE = 800
};
enum {
    FILE_PUT_PROBE,
    FILE_PUT_SEND,
    FILE_PUT_END,
    FILE_PUT_REPLY,
    FILE_PUT_POST
};
struct file_put {
    struct conn stream;
    struct loop_timer timer;
    struct http1 response;
    struct file_hashes hashes;
    struct localapi_req *request;
    struct localapi_file_progress *progress;
    struct netaddr address;
    struct file_post post;
    int64_t declared, offset, left, peer_length, post_length;
    size_t used, sent, input_used, input_sent, replay_used, replay_sent, post_used;
    unsigned post_status;
    uint8_t phase, connected, complete, comparing, multipart, skip_part;
    char path[FILE_PUT_PATH_SIZE];
    uint8_t input[LOCALAPI_RECEIVE_BATCH];
    uint8_t buffer[2 * TAILDROP_BUFFER_SIZE];
    char post_body[2 * TAILDROP_BUFFER_SIZE];
    uint8_t replay[TAILDROP_HASH_BLOCK];
};
static struct file_put localapi_file_puts[TAILDROP_OUTGOING_MAX];
static const char text_type[] = "text/plain; charset=utf-8";
static void close_peer(struct file_put *t)
{
    loop_timer_stop(&t->timer);
    conn_close(&t->stream);
}
static void cancel_put(void *ctx)
{
    struct file_put *t = file_put_request(ctx)->transfer;
    close_peer(t);
    localapi_file_progress_finish(t->progress, 1);
    localapi_file_progress_post_end(&t->post.manifest);
    t->request = NULL;
}
static struct localapi_req *end_request(struct file_put *t)
{
    struct localapi_req *r = t->request;
    if (t->multipart ? !t->post.eof : !t->complete)
        localapi_close_after_reply(r);
    cancel_put(r);
    localapi_defer(r, NULL);
    return r;
}
static void finish_post(struct file_put *t)
{
    struct localapi_req *r = end_request(t);
    const char *type = t->post_used || t->post_length >= 0 ? text_type : NULL;
    /* The reference's buffered POST writer retains the first PeerAPI Content-Length.
     * net/http rejects its combined Write when the body exceeds that length. */
    if (t->post_length >= 0 && t->post_used > (uint64_t)t->post_length)
        localapi_reply_truncated(r, t->post_status, type, (long)t->post_length);
    else
        localapi_reply_bytes(r, t->post_status, type, t->post_body, t->post_used);
}
static void put_result(struct file_put *t, unsigned status, int64_t length)
{
    if (status < 400 && !t->left)
        localapi_file_progress_sent(t->progress, 0);
    localapi_file_progress_finish(t->progress, 1);
    t->progress = NULL;
    if (!t->multipart) {
        struct localapi_req *r = end_request(t);
        localapi_reply_bytes(r, status, t->used ? text_type : NULL, (char *)t->buffer, t->used);
        return;
    }
    t->post_status = status;
    if (t->post_length < 0)
        t->post_length = length;
    if (t->used > sizeof t->post_body - t->post_used) {
        t->post_status = 500;
        t->post_length = -1;
        t->post_used = fmt(t->post_body, sizeof t->post_body, "response too large\n");
    } else {
        memcpy(t->post_body + t->post_used, t->buffer, t->used);
        t->post_used += t->used;
    }
    if (t->post_status >= 400) {
        finish_post(t);
        return;
    }
    close_peer(t);
    t->phase = FILE_PUT_POST;
    t->skip_part = !t->complete;
    conn_wake(&t->stream);
}
static void put_failed(struct file_put *t)
{
    t->used = 0;
    put_result(t, 502, -1);
}
static int append(void *ctx, const uint8_t *data, size_t len)
{
    struct file_put *t = ctx;
    if (len > sizeof t->buffer - t->used)
        return -1;
    memcpy(t->buffer + t->used, data, len);
    t->used += len;
    return 0;
}
static int open_peer(struct file_put *t, unsigned timeout)
{
    t->connected = 0;
    t->sent = 0;
    if (conn_dial(&t->stream, &t->address))
        return -1;
    loop_timer_set(&t->timer, timeout);
    return 0;
}
static void begin_send(struct file_put *t)
{
    close_peer(t);
    t->phase = FILE_PUT_SEND;
    t->left = t->declared < 0 ? -1 : t->declared - t->offset;
    t->used = 0;
    char range[32];
    fmt(range, sizeof range, "bytes=%lld-", (long long)t->offset);
    const struct http1_header headers[] = {{"Connection", "close"}, {"Range", range}};
    const struct http1_request request = {.method = "PUT",
                                          .target = t->path,
                                          .host = "peer",
                                          .headers = headers,
                                          .count = t->offset ? 2 : 1,
                                          .length = t->left};
    if (http1_write_head(&request, append, t) || open_peer(t, FILE_PUT_CONNECT_MS))
        put_failed(t);
}
static void put_timeout(struct loop_timer *timer)
{
    struct file_put *t = container_of(timer, struct file_put, timer);
    if (t->phase != FILE_PUT_PROBE) {
        put_failed(t);
        return;
    }
    if (t->comparing) {
        /* The reference finishes comparing the current block before fetching another hash. */
        t->hashes.ended = 1;
        t->hashes.used = t->hashes.consumed = 0;
        return;
    }
    begin_send(t);
}
static void read_response(struct file_put *t)
{
    for (;;) {
        uint8_t input[1024];
        ssize_t n = conn_read(&t->stream, input, sizeof input);
        if (n < 0 && errno == EAGAIN)
            return;
        size_t used;
        int rc = n < 0 ? HTTP1_ERROR : http1_feed(&t->response, input, (size_t)n, &used);
        if (rc == HTTP1_DONE) {
            put_result(t, t->response.status, t->peer_length);
            return;
        }
        if (rc != HTTP1_MORE || !n) {
            put_failed(t);
            return;
        }
    }
}
static int response_head(void *ctx)
{
    struct file_put *t = ctx;
    t->peer_length = t->response.has_length && t->response.remaining <= INT64_MAX
        ? (int64_t)t->response.remaining
        : -1;
    return 0;
}
static void begin_reply(struct file_put *t)
{
    t->used = t->sent = 0;
    t->phase = FILE_PUT_REPLY;
    t->peer_length = -1;
    http1_init(&t->response, NULL, append, t);
    t->response.headers_done = response_head;
}
/* 1 when drained, 0 when waiting to write, -1 on a broken connection. */
static int flush_peer(struct file_put *t)
{
    while (t->sent < t->used) {
        ssize_t n = conn_write(&t->stream, t->buffer + t->sent, t->used - t->sent);
        if (n < 0 && errno == EAGAIN)
            return 0;
        if (n <= 0)
            return -1;
        t->sent += (size_t)n;
    }
    t->used = t->sent = 0;
    return 1;
}
static void begin_probe(struct file_put *t)
{
    t->phase = FILE_PUT_PROBE;
    t->used = t->input_used = t->input_sent = t->replay_used = t->replay_sent = 0;
    t->offset = 0;
    t->complete = t->comparing = 0;
    localapi_file_hashes_init(&t->hashes, &t->response);
    char host[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&t->address, host, sizeof host);
    t->used = fmt((char *)t->buffer, sizeof t->buffer,
                  "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", t->path, host);
    if (open_peer(t, FILE_PUT_PROBE_MS))
        begin_send(t);
}
static void advance_post(struct file_put *t)
{
    for (;;) {
        size_t len;
        switch (localapi_file_post_next(&t->post, t->input, &len)) {
        case FILE_POST_MANIFEST:
            localapi_file_progress_manifest(&t->post.manifest);
            continue;
        case FILE_POST_FILE: {
            struct localapi_outgoing_file file;
            localapi_file_manifest_find(&t->post.manifest, t->post.filename, &file);
            t->declared = file.status.length;
            t->progress = localapi_file_progress_part(&t->post.manifest, &file);
            if (localapi_file_put_path(t->path, sizeof t->path, file.name)) {
                t->used = fmt((char *)t->buffer, sizeof t->buffer, "bogus peer URL\n");
                t->post_length = -1;
                localapi_file_progress_finish(t->progress, 0);
                t->progress = NULL;
                put_result(t, 500, -1);
            } else
                begin_probe(t);
            return;
        }
        case FILE_POST_DATA:
            if (t->skip_part)
                continue;
            t->input_used = len;
            conn_wake(&t->stream);
            return;
        case FILE_POST_FILE_END:
            if (t->skip_part) {
                t->skip_part = 0;
                continue;
            }
            t->complete = 1;
            conn_wake(&t->stream);
            return;
        case FILE_POST_DONE:
            finish_post(t);
            return;
        case FILE_POST_INVALID:
            t->used = fmt((char *)t->buffer, sizeof t->buffer, "%s\n", t->post.error);
            t->post_length = -1;
            put_result(t, 400, -1);
            return;
        case FILE_POST_BROKEN:
            put_failed(t);
            return;
        case FILE_POST_WAIT:
            localapi_receive_resume(t->request);
            return;
        }
    }
}
static void receive_more(struct file_put *t)
{
    t->input_used = t->input_sent = 0;
    if (t->multipart)
        advance_post(t);
    else
        localapi_receive_resume(t->request);
}
static void compare_blocks(struct file_put *t)
{
    for (;;) {
        if (!t->comparing) {
            int rc = localapi_file_hashes_next(&t->hashes, &t->response, &t->stream);
            if (rc < 0)
                begin_send(t);
            if (rc <= 0)
                return;
            t->comparing = 1;
        }
        size_t count = t->hashes.size - t->replay_used;
        if (count > t->input_used - t->input_sent)
            count = t->input_used - t->input_sent;
        memcpy(t->replay + t->replay_used, t->input + t->input_sent, count);
        t->replay_used += count;
        t->input_sent += count;
        if (count)
            localapi_file_progress_sent(t->progress, count);
        if (t->replay_used < t->hashes.size && !t->complete) {
            receive_more(t);
            return;
        }
        uint8_t sum[32];
        crypto_sha256(sum, t->replay, t->replay_used);
        if (!t->replay_used || memcmp(sum, t->hashes.sum, sizeof sum) != 0) {
            begin_send(t);
            return;
        }
        t->offset += (int64_t)t->replay_used;
        t->replay_used = 0;
        t->comparing = 0;
    }
}
/* Queue at most one normal upload batch, including any replay bytes. */
static int queue_payload(struct file_put *t)
{
    size_t *sent = &t->replay_sent;
    size_t used = t->replay_used;
    const uint8_t *data = t->replay;
    if (*sent == used) {
        sent = &t->input_sent;
        used = t->input_used;
        data = t->input;
    }
    size_t n = used - *sent;
    if (!n)
        return 0;
    if (n > TAILDROP_BUFFER_SIZE)
        n = TAILDROP_BUFFER_SIZE;
    int discard = t->declared == 0 && t->offset == 0;
    if (!discard && t->left >= 0) {
        if (!t->left)
            return -1;
        if ((uint64_t)t->left < n)
            n = (size_t)t->left;
        t->left -= (int64_t)n;
    }
    int rc = 0;
    if (!discard)
        rc = t->left < 0 ? http1_write_chunk(append, t, data + *sent, n)
                         : append(t, data + *sent, n);
    if (sent == &t->input_sent)
        localapi_file_progress_sent(t->progress, n);
    *sent += n;
    return rc ? -1 : 1;
}
static void send_payload(struct file_put *t)
{
    for (;;) {
        int rc = flush_peer(t);
        if (rc < 0) {
            put_failed(t);
            return;
        }
        if (!rc)
            return;
        if (t->phase == FILE_PUT_END)
            break;
        rc = queue_payload(t);
        if (rc > 0)
            continue;
        if (!rc && t->complete)
            localapi_file_progress_sent(t->progress, 0);
        if (rc < 0 || (t->complete && t->left > 0)) {
            put_failed(t);
            return;
        }
        if (!t->complete) {
            receive_more(t);
            return;
        }
        if (t->left < 0 && http1_write_chunk(append, t, NULL, 0)) {
            put_failed(t);
            return;
        }
        t->phase = FILE_PUT_END;
    }
    begin_reply(t);
    read_response(t);
}
static void put_ready(struct conn *stream, unsigned events)
{
    struct file_put *t = container_of(stream, struct file_put, stream);
    if (t->phase == FILE_PUT_POST) {
        advance_post(t);
        return;
    }
    if (!t->connected) {
        if (!(events & CONN_OUT)) {
            if (events & CONN_HUP) {
                if (t->phase == FILE_PUT_PROBE)
                    begin_send(t);
                else
                    put_failed(t);
            }
            return;
        }
        t->connected = 1;
        if (t->phase != FILE_PUT_PROBE)
            loop_timer_stop(&t->timer);
    }
    if (t->phase == FILE_PUT_PROBE) {
        int rc = flush_peer(t);
        if (rc < 0)
            begin_send(t);
        else if (rc > 0)
            compare_blocks(t);
    } else if (t->phase != FILE_PUT_REPLY && !(events & (CONN_IN | CONN_HUP)))
        send_payload(t);
    else {
        if (t->phase != FILE_PUT_REPLY)
            begin_reply(t);
        read_response(t);
    }
}
static void upload_body(struct localapi_req *r, const uint8_t *data, size_t len)
{
    struct file_put *t = file_put_request(r)->transfer;
    if (t->multipart) {
        if (localapi_file_post_feed(&t->post, data, len))
            put_failed(t);
        else
            conn_wake(&t->stream);
        return;
    }
    if (len > sizeof t->input - t->input_used) {
        put_failed(t);
        return;
    }
    if (data) {
        memcpy(t->input + t->input_used, data, len);
        t->input_used += len;
    } else
        t->complete = 1;
    if (t->connected)
        conn_wake(&t->stream);
}
static struct file_put *free_transfer(void)
{
    for (unsigned i = 0; i < TAILDROP_OUTGOING_MAX; i++)
        if (!localapi_file_puts[i].request)
            return &localapi_file_puts[i];
    return NULL;
}
void localapi_serve_file_put(struct localapi_req *r)
{
    struct netaddr address;
    const char *target = localapi_file_put_target(r, &address);
    if (!target)
        return;
    struct file_put *t = free_transfer();
    if (!t) {
        localapi_reply_error(r, 503, "too many outgoing transfers");
        return;
    }
    t->multipart = strcmp(localapi_method(r), "POST") == 0;
    if (!t->multipart && localapi_file_put_path(t->path, sizeof t->path, target)) {
        localapi_reply_error(r, 500, "bogus peer URL");
        return;
    }
    t->request = r;
    t->address = address;
    t->declared = localapi_receive_length(r);
    t->stream.ready = put_ready;
    t->timer.cb = put_timeout;
    file_put_request(r)->transfer = t;
    t->progress = NULL;
    localapi_receive(r, upload_body, cancel_put);
    if (t->multipart) {
        localapi_file_post_init(&t->post, target);
        t->post_status = 200;
        t->post_used = t->skip_part = 0;
        t->post_length = -1;
        t->phase = FILE_PUT_POST;
        conn_wake(&t->stream);
    } else {
        t->progress = localapi_file_progress_start(localapi_path_rest(r), t->declared);
        begin_probe(t);
    }
}

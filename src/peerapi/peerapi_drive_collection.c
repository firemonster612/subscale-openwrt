/* Serve PROPFIND for the drive root and its virtual share directories. */
#include "base/lit.h"
#include "base/loop.h"
#include "drive/drive_collection.h"
#include "drive/drive_supervisor.h"
#include "peerapi/peerapi_drive_internal.h"
#include "peerapi/peerapi_drive_policy.h"
#include "peerapi/peerapi_internal.h"
#include "proto/http1.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

int peerapi_drive_collection_add(struct drive_proxy_queue *q, const char *name)
{
    return peerapi_drive_queue_push(q, "/", 1) ||
        peerapi_drive_queue_push(q, name, strlen(name) + 1);
}

static int list_shares(struct peerapi_drive *d)
{
    const struct drive_proxy_queue *grants = &d->download;
    const char *name;
    for (unsigned i = 0; (name = drive_supervisor_share(i)); i++)
        if (peerapi_drive_permission(grants->data, grants->used, name) > DRIVE_PERMISSION_NONE &&
            peerapi_drive_collection_add(&d->upload, name))
            return -1;
    return 0;
}

static int buffer_xml(void *ctx, const uint8_t *data, size_t len)
{
    return peerapi_drive_queue_push(ctx, data, len);
}

enum drive_proxy_error peerapi_drive_collection(struct peerapi_drive *d, const char *share,
                                                const char *depth)
{
    int list = !strcmp(depth, "1") || !strcmp(depth, "infinity") || !*depth;
    if (!list && strcmp(depth, "0") != 0)
        return DRIVE_PROXY_DAV_BAD_REQUEST;
    d->upload.used = 0;
    if (*share) {
        if (!drive_supervisor_endpoint(share))
            return DRIVE_PROXY_DAV_NOT_FOUND;
        if (peerapi_drive_collection_add(&d->upload, share))
            return DRIVE_PROXY_HEADER_LIMIT;
    } else if (peerapi_drive_queue_push(&d->upload, "", 1) || (list && list_shares(d))) {
        return DRIVE_PROXY_HEADER_LIMIT;
    }
    return peerapi_drive_collection_open(d);
}

enum drive_proxy_error peerapi_drive_collection_open(struct peerapi_drive *d)
{
    d->download.used = 0;
    enum drive_collection_op op =
        !strcmp(d->peer->method, "PROPPATCH") ? DRIVE_COLLECTION_PATCH : DRIVE_COLLECTION_FIND;
    d->collection = drive_collection_open(buffer_xml, &d->download, op);
    return d->collection ? DRIVE_PROXY_OK : DRIVE_PROXY_BAD_GATEWAY;
}

static int next_entry(struct peerapi_drive *d)
{
    struct drive_proxy_queue *output = &d->download, *names = &d->upload;
    output->sent = output->used = 0;
    if (names->sent > names->used)
        return 0;
    if (names->sent == names->used) {
        char peer[sizeof d->peer->path];
        int next = peerapi_drive_next_peer(d, peer, sizeof peer);
        if (next)
            return next < 0 ? -1 : drive_collection_entry(d->collection, peer, d->collection_time);
        names->sent++;
        return drive_collection_finish(d->collection);
    }
    const char *path = names->data + names->sent;
    names->sent += strlen(path) + 1;
    return drive_collection_entry(d->collection, path, d->collection_time);
}

static size_t collection_next(struct peerapi_conn *c)
{
    struct peerapi_drive *d = c->drive;
    struct drive_proxy_queue *q = &d->download;
    if (q->sent == q->used && next_entry(d))
        return 0;
    size_t n = q->used - q->sent;
    if (n > sizeof c->buf)
        n = sizeof c->buf;
    memcpy(c->buf, q->data + q->sent, n);
    q->sent += n;
    return n;
}

int peerapi_drive_collection_feed(struct peerapi_drive *d, int result)
{
    struct peerapi_conn *c = d->peer;
    loop_timer_set(&c->timer, PEERAPI_IDLE_MS);
    if (result == HTTP1_MORE)
        return 0;
    if (result != HTTP1_DONE || drive_collection_ready(d->collection)) {
        peerapi_reply(c, 400, "text/plain; charset=utf-8", LIT("Bad Request"));
        return 1;
    }
    d->collection_time = time(NULL);
    if (next_entry(d)) {
        peerapi_error(c, 500, "taildrive collection response exceeds limit");
        return 1;
    }
    c->reply_next = collection_next;
    peerapi_reply(c, 207, "text/xml; charset=utf-8", "", 0);
    return 1;
}

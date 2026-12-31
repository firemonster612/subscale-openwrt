/* Cache bounded PROPFIND replies from the accessor's remote peers. */
#include "base/fmt.h"
#include "base/loop.h"
#include "drive/drive_collection.h"
#include "peerapi/peerapi_drive.h"
#include "peerapi/peerapi_drive_internal.h"
#include <stdint.h>
#include <string.h>

enum {
    DRIVE_CACHE_ENTRIES = 4,
    DRIVE_CACHE_TTL_MS = 10000,
    DRIVE_CACHE_BODY = DRIVE_PROXY_QUEUE,
};

static struct drive_cache_entry {
    uint64_t expires, epoch;
    unsigned depth, status;
    size_t used;
    uint8_t receiving;
    char path[sizeof((struct peerapi_conn *)0)->path];
    char body[DRIVE_CACHE_BODY];
} peerapi_drive_cache[DRIVE_CACHE_ENTRIES];
static uint64_t peerapi_drive_cache_epoch;

void peerapi_drive_cache_invalidate(void)
{
    peerapi_drive_cache_epoch++;
}

static unsigned depth_key(const char *depth)
{
    return !strcmp(depth, "infinity") ? 2u : (unsigned)(!strcmp(depth, "1"));
}

static struct drive_cache_entry *find_entry(const char *path, unsigned depth)
{
    uint64_t now = loop_now();
    for (unsigned i = 0; i < DRIVE_CACHE_ENTRIES; i++) {
        struct drive_cache_entry *entry = &peerapi_drive_cache[i];
        if (entry->epoch == peerapi_drive_cache_epoch && entry->expires > now &&
            entry->depth == depth && !strcmp(path, entry->path)) {
            entry->expires = now + DRIVE_CACHE_TTL_MS;
            return entry;
        }
    }
    return NULL;
}

static enum drive_proxy_error prepare_reply(struct peerapi_conn *c, unsigned status,
                                            const struct drive_cache_entry *entry,
                                            const struct drive_propfind_item *item)
{
    struct peerapi_drive *d = peerapi_drive_reserve(c, NULL);
    if (!d)
        return DRIVE_PROXY_BUSY;
    d->cached_status = (uint16_t)status;
    if (!entry)
        return DRIVE_PROXY_OK;
    struct drive_proxy_queue *q = &d->download;
    int error = item ? peerapi_drive_queue_push(q, entry->body, item->head) ||
            peerapi_drive_queue_push(q, entry->body + item->start, item->end - item->start) ||
            peerapi_drive_queue_push(q, entry->body + item->tail, entry->used - item->tail)
                     : peerapi_drive_queue_push(q, entry->body, entry->used);
    return error ? DRIVE_PROXY_BAD_GATEWAY : DRIVE_PROXY_OK;
}

enum drive_proxy_error peerapi_drive_cache_lookup(struct peerapi_conn *c, const char *path,
                                                  const char *depth)
{
    unsigned key = depth_key(depth);
    const struct drive_cache_entry *entry = find_entry(path, key);
    if (entry)
        return prepare_reply(c, entry->status, entry, NULL);
    if (key)
        return DRIVE_PROXY_OK;
    char parent[sizeof c->path];
    const char *slash = strrchr(path, '/');
    entry = find_entry(path, 1);
    if (!entry && slash) {
        fmt(parent, sizeof parent, "%.*s", (int)(slash - path), path);
        entry = find_entry(parent, 1);
    }
    if (!entry)
        return DRIVE_PROXY_OK;
    if (entry->status == 404)
        return prepare_reply(c, 404, NULL, NULL);
    struct drive_propfind_item item;
    int found = drive_propfind_item(&item, entry->body, entry->used, path);
    if (found < 0)
        return DRIVE_PROXY_OK;
    return found ? prepare_reply(c, 207, entry, &item) : prepare_reply(c, 404, NULL, NULL);
}

void peerapi_drive_cache_begin(struct peerapi_drive *d, const char *path, const char *depth)
{
    struct drive_cache_entry *available = NULL;
    uint64_t now = loop_now();
    for (unsigned i = 0; i < DRIVE_CACHE_ENTRIES; i++) {
        struct drive_cache_entry *entry = &peerapi_drive_cache[i];
        if (entry->receiving)
            continue;
        if (entry->epoch != peerapi_drive_cache_epoch || entry->expires <= now) {
            available = entry;
            break;
        }
        if (!available || entry->expires < available->expires)
            available = entry;
    }
    if (!available)
        return;
    available->expires = 0;
    available->epoch = peerapi_drive_cache_epoch;
    available->depth = depth_key(depth);
    available->used = 0;
    available->receiving = 1;
    fmt_copy(available->path, sizeof available->path, path);
    d->cache_entry = available;
}

void peerapi_drive_cache_cancel(struct peerapi_drive *d)
{
    if (d->cache_entry) {
        d->cache_entry->receiving = 0;
        d->cache_entry = NULL;
    }
}

void peerapi_drive_cache_receive(struct peerapi_drive *d)
{
    struct drive_cache_entry *entry = d->cache_entry;
    if (!entry || !d->response_header)
        return;
    const struct drive_proxy_queue *q = &d->download;
    size_t len = q->used - q->body_at;
    unsigned status = d->response.status;
    if ((status != 207 && status != 404) || entry->epoch != peerapi_drive_cache_epoch ||
        len > sizeof entry->body - entry->used) {
        peerapi_drive_cache_cancel(d);
        return;
    }
    memcpy(entry->body + entry->used, q->data + q->body_at, len);
    entry->used += len;
    if (d->response_done) {
        entry->status = status;
        entry->expires = loop_now() + DRIVE_CACHE_TTL_MS;
        peerapi_drive_cache_cancel(d);
    }
}

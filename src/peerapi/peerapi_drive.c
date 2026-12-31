/* Authorize and route Taildrive HTTP requests to the supervised loopback server.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "peerapi/peerapi_drive.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "drive/drive_collection.h"
#include "drive/drive_supervisor.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "netmap/netmap_key.h"
#include "peerapi/peerapi_drive_internal.h"
#include "peerapi/peerapi_drive_policy.h"
#include "peerapi/peerapi_internal.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static struct peerapi_drive peerapi_drive_slots[DRIVE_PROXY_SLOTS];

struct peerapi_drive *peerapi_drive_reserve(struct peerapi_conn *c, const struct nm_node *peer)
{
    struct peerapi_drive *free = NULL;
    unsigned held = 0, local = 0;
    const struct node_public *upstream = c->drive_local && peer ? netmap_node_key(peer) : NULL;
    /* Only the accessor's virtual directories use slot zero. */
    unsigned first = peer != NULL, end = peer ? DRIVE_PROXY_SLOTS : 1;
    for (unsigned i = first; i < end; i++) {
        struct peerapi_drive *d = &peerapi_drive_slots[i];
        if (!d->peer) {
            if (!free)
                free = d;
        } else if (upstream && d->peer->drive_local) {
            held += key_node_equal(&d->upstream, upstream);
            local++;
        } else if (!c->drive_local && !d->peer->drive_local) {
            held += peerapi_peer(&d->peer->remote) == peer;
        }
    }
    if (!free || held >= (upstream ? 1u : DRIVE_PROXY_PEER_SLOTS) ||
        local >= PEERAPI_DRIVE_CONNECTIONS - 1)
        return NULL;
    memset(free, 0, sizeof *free);
    free->peer = c;
    if (upstream)
        free->upstream = *upstream;
    c->drive = free;
    memcpy(free->upload.data, c->drive_headers, c->used);
    free->upload.used = c->used;
    c->used = 0;
    return free;
}

static int forwarded(const char *name)
{
    static const char *const headers[] = {
        "connection",      "destination",       "depth",         "expect",   "if",
        "if-match",        "if-modified-since", "if-none-match", "if-range", "if-unmodified-since",
        "lock-token",      "overwrite",         "range",         "timeout",  "accept-encoding",
        "accept-language", "user-agent",
    };
    for (size_t i = 0; i < sizeof headers / sizeof *headers; i++)
        if (!strcmp(headers[i], name))
            return 1;
    return 0;
}

int peerapi_drive_local(const struct peerapi_conn *c)
{
    return c->drive_local;
}

void peerapi_drive_header(struct peerapi_conn *c, const char *name, const char *value)
{
    if (!strcmp(name, ":path")) {
        char path[sizeof c->path];
        c->drive_request = c->drive_local ||
            (UTS_HAS_PEERAPISERVER && peerapi_drive_path(path, sizeof path, c->path) == 1);
        return;
    }
    if (!c->drive_request || c->drive || c->drive_status ||
        (!forwarded(name) && !(c->drive_local && !strcmp(name, "host"))))
        return;
    size_t key = strlen(name) + 1, len = strlen(value) + 1;
    if (key + len > sizeof c->drive_headers - c->used) {
        c->drive_status = DRIVE_PROXY_HEADER_LIMIT;
        return;
    }
    memcpy(c->drive_headers + c->used, name, key);
    memcpy(c->drive_headers + c->used + key, value, len);
    c->used += key + len;
}

static const char *next_header(const char *at, const char **name, const char **value)
{
    *name = at;
    *value = at + strlen(at) + 1;
    return *value + strlen(*value) + 1;
}

static const char *stored_header(const char *headers, size_t len, const char *name, const char *hop)
{
    for (const char *at = headers, *key, *value; at < headers + len;) {
        at = next_header(at, &key, &value);
        if (!strcmp(name, key) && (!hop || http1_hop_header(hop, value)))
            return value;
    }
    return "";
}

const char *peerapi_drive_request_header(const struct peerapi_conn *c, const char *name)
{
    return stored_header(c->drive_headers, c->used, name, NULL);
}

static enum drive_proxy_error rewrite_headers(struct peerapi_drive *d,
                                              const struct drive_proxy_path *path)
{
    struct drive_proxy_queue *q = &d->upload;
    for (const char *at = q->data, *key, *value; at < q->data + q->used;) {
        at = next_header(at, &key, &value);
        if (!strcmp(key, "expect") || !strcmp(key, "host") || http1_hop_header(key, "") ||
            *stored_header(q->data, q->used, "connection", key))
            continue;
        char rewritten[DRIVE_PROXY_HEAD];
        if (!strcmp(key, "destination") && *value) {
            unsigned status = peerapi_drive_destination(rewritten, sizeof rewritten, value,
                                                        path->child, path->skip);
            if (status)
                return status == 409 ? DRIVE_PROXY_DESTINATION : DRIVE_PROXY_INVALID_DESTINATION;
            value = rewritten;
        } else if (!strcmp(key, "if") && *value) {
            if (peerapi_drive_if(rewritten, sizeof rewritten, value, path->relative))
                return DRIVE_PROXY_HEADER_LIMIT;
            value = rewritten;
        }
        if (peerapi_drive_queue_header(&d->download, key, value))
            return DRIVE_PROXY_HEADER_LIMIT;
    }
    return DRIVE_PROXY_OK;
}

static int request_line(struct peerapi_drive *d, const char *host, const char *target)
{
    struct drive_proxy_queue *q = &d->download;
    const char *method = d->peer->method;
    int xml = !strcmp(method, "PROPFIND") || !strcmp(method, "LOCK");
    const char *rewrite = xml && !d->peer->drive_local ? "x-subscale-drive-proxy: 1\r\n" : "";
    d->rewrite = xml && d->peer->drive_local;
    q->used = fmt(q->data, sizeof q->data,
                  "%s %s HTTP/1.1\r\nHost: %s\r\n"
                  "Connection: close\r\n%s",
                  method, target, host, rewrite);
    return q->used >= DRIVE_PROXY_HEAD ? -1 : 0;
}

enum drive_proxy_error peerapi_drive_forward(struct peerapi_drive *d, const struct netaddr *addr,
                                             const char *host, const char *target,
                                             const struct drive_proxy_path *path)
{
    struct http1 *p = &d->peer->parser;
    if (request_line(d, host, target))
        return DRIVE_PROXY_HEADER_LIMIT;
    enum drive_proxy_error err = rewrite_headers(d, path);
    if (err)
        return err;
    struct drive_proxy_queue *q = &d->download;
    if (http1_write_framing(p, peerapi_drive_queue_header, q) ||
        peerapi_drive_queue_push(q, LIT("\r\n")) || q->used > DRIVE_PROXY_HEAD)
        return DRIVE_PROXY_HEADER_LIMIT;
    memcpy(d->upload.data, q->data, q->used);
    d->upload.used = d->upload.body_at = q->used;
    q->used = 0;
    if (d->peer->drive_local ? conn_dial(&d->child, addr) : conn_dial_bare(&d->child, addr))
        return DRIVE_PROXY_BAD_GATEWAY;
    d->started = 1;
    return DRIVE_PROXY_OK;
}

static enum drive_proxy_error authorize(const struct peerapi_conn *c, const struct nm_node *peer,
                                        struct json_w *grants, const char *share,
                                        enum drive_permission *permission)
{
    const struct netmap *m = peerapi_current_map();
    if (!netmap_node_has_cap(m, netmap_self(m), "drive:share"))
        return DRIVE_PROXY_DISABLED;
    if (!peer || !netmap_grants_values(grants, m, peer, &c->remote, "tailscale.com/cap/drive"))
        return DRIVE_PROXY_FORBIDDEN;
    if (grants->overflow)
        return DRIVE_PROXY_BAD_GRANTS;
    *permission = peerapi_drive_permission(grants->buf, grants->len, share);
    if (*permission == DRIVE_PERMISSION_INVALID)
        return DRIVE_PROXY_BAD_GRANTS;
    if (!peerapi_drive_write_method(c->method))
        return DRIVE_PROXY_OK;
    if (*permission == DRIVE_PERMISSION_NONE)
        return DRIVE_PROXY_NO_PERMISSION;
    return *permission == DRIVE_PERMISSION_READ ? DRIVE_PROXY_READ_ONLY : DRIVE_PROXY_OK;
}

static enum drive_proxy_error route(struct peerapi_conn *c)
{
    char path[sizeof c->path], share[sizeof c->path];
    if (peerapi_drive_path(path, sizeof path, c->path) != 1)
        return DRIVE_PROXY_BAD_REQUEST;
    size_t n = strcspn(path, "/");
    memcpy(share, path, n);
    share[n] = 0;
    const char *relative = path + n;
    char grant_json[DRIVE_PROXY_QUEUE];
    struct json_w grants;
    json_w_init(&grants, grant_json, sizeof grant_json);
    const struct nm_node *peer = peerapi_peer(&c->remote);
    enum drive_permission permission;
    enum drive_proxy_error err = authorize(c, peer, &grants, share, &permission);
    if (err)
        return err;
    const char *depth = stored_header(c->drive_headers, c->used, "depth", NULL);
    int deep = !strcmp(depth, "1") || !strcmp(depth, "infinity");
    int propfind = !strcmp(c->method, "PROPFIND");
    int collection = propfind && (!*share || (!*relative && !deep));
    if (*share && permission == DRIVE_PERMISSION_NONE)
        return collection ? DRIVE_PROXY_DAV_NOT_FOUND : DRIVE_PROXY_NOT_FOUND;
    if (!strcmp(c->method, "LOCK") && (!*share || (!*relative && !deep)))
        return DRIVE_PROXY_LOCK_ROOT;
    struct peerapi_drive *d = peerapi_drive_reserve(c, peer);
    if (!d)
        return DRIVE_PROXY_BUSY;
    if (collection) {
        memcpy(d->download.data, grant_json, grants.len);
        d->download.used = grants.len;
        return peerapi_drive_collection(d, share, depth);
    }
    const char *endpoint = drive_supervisor_endpoint(share);
    if (!endpoint)
        return DRIVE_PROXY_NOT_FOUND;
    if (!*endpoint)
        return DRIVE_PROXY_NO_CHILD;
    size_t token = strcspn(endpoint, "|");
    char target[DRIVE_PROXY_HEAD];
    size_t start = fmt(target, sizeof target, "/%.*s/", (int)token, endpoint);
    if (peerapi_drive_escape(target + start, sizeof target - start, path, 1))
        return DRIVE_PROXY_HEADER_LIMIT;
    const char *host = endpoint + token + 1;
    struct netaddr addr;
    if (netaddr_parse_port(&addr, host))
        return DRIVE_PROXY_BAD_GATEWAY;
    const struct drive_proxy_path parts = {share, relative, 0};
    return peerapi_drive_forward(d, &addr, host, target, &parts);
}

int peerapi_drive_headers_done(struct peerapi_conn *c)
{
    if (!c->drive_request)
        return 0;
    const char *expect = stored_header(c->drive_headers, c->used, "expect", NULL);
    if (*expect && !http1_header_token(expect, "100-continue"))
        c->drive_status = DRIVE_PROXY_UNSUPPORTED_EXPECT;
    else if (!c->drive_local && (c->foreign || !c->host_valid))
        c->drive_status = DRIVE_PROXY_INVALID_PEER;
    int interim = *expect && c->parser.minor && (c->parser.remaining || c->parser.chunked);
    if (!c->drive_status) {
        const char *depth = stored_header(c->drive_headers, c->used, "depth", NULL);
        c->drive_status = c->drive_local ? peerapi_drive_local_route(c, depth)
            : UTS_HAS_PEERAPISERVER      ? route(c)
                                         : DRIVE_PROXY_DISABLED;
        if (c->drive)
            c->drive->interim = interim;
    }
    return c->drive_status ? -1 : 0;
}

int peerapi_drive_body(struct peerapi_conn *c, const uint8_t *data, size_t len)
{
    if (!c->drive)
        return 0;
    struct peerapi_drive *d = c->drive;
    if (d->cached_status)
        return 1;
    int error = d->collection ? drive_collection_body(d->collection, data, len)
                              : peerapi_drive_queue_push(&d->upload, data, len);
    return error ? -1 : 1;
}

size_t peerapi_drive_reply_headers(const struct peerapi_conn *c, struct http1_header *h)
{
    if (c->drive_status != DRIVE_PROXY_DAV_OPTIONS)
        return 0;
    h[0] = (struct http1_header){"Allow",
                                 "OPTIONS, LOCK, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND"};
    h[1] = (struct http1_header){"DAV", "1, 2"};
    h[2] = (struct http1_header){"MS-Author-Via", "DAV"};
    return 3;
}

static void drive_error(struct peerapi_conn *c, enum drive_proxy_error error)
{
    static const struct {
        unsigned status;
        const char *text;
    } responses[] = {
        [DRIVE_PROXY_BUSY] = {502, NULL},
        [DRIVE_PROXY_BAD_REQUEST] = {400, "400 Bad Request"},
        [DRIVE_PROXY_INVALID_PEER] = {403, "invalid peerapi request"},
        [DRIVE_PROXY_DISABLED] = {404, "taildrive not enabled"},
        [DRIVE_PROXY_FORBIDDEN] = {403, "taildrive not permitted"},
        [DRIVE_PROXY_BAD_GRANTS] = {500, "unable to parse taildrive permissions"},
        [DRIVE_PROXY_NO_PERMISSION] = {404, "not found"},
        [DRIVE_PROXY_NOT_FOUND] = {404, NULL},
        [DRIVE_PROXY_READ_ONLY] = {403, "permission denied"},
        [DRIVE_PROXY_DESTINATION] = {400, "Destination across shares is not supported"},
        [DRIVE_PROXY_INVALID_DESTINATION] = {400, "invalid Destination"},
        [DRIVE_PROXY_NO_CHILD] = {500, "unable to determine address for share"},
        [DRIVE_PROXY_BAD_GATEWAY] = {502, NULL},
        [DRIVE_PROXY_UNSUPPORTED_EXPECT] = {417, NULL},
        [DRIVE_PROXY_HEADER_LIMIT] = {431, "431 Request Header Fields Too Large"},
        [DRIVE_PROXY_LOCK_ROOT] = {405, "locking of top level directories is not allowed"},
        [DRIVE_PROXY_DAV_BAD_REQUEST] = {400, NULL},
        [DRIVE_PROXY_DAV_NOT_FOUND] = {404, NULL},
        [DRIVE_PROXY_DAV_METHOD] = {405, NULL},
        [DRIVE_PROXY_DAV_FORBIDDEN] = {403, NULL},
        [DRIVE_PROXY_DAV_PRECONDITION_FAILED] = {412, NULL},
        [DRIVE_PROXY_DAV_BAD_GATEWAY] = {502, NULL},
        [DRIVE_PROXY_DAV_CONFLICT] = {409, NULL},
        [DRIVE_PROXY_DAV_OPTIONS] = {200, NULL},
        [DRIVE_PROXY_DAV_CREATED] = {201, NULL},
        [DRIVE_PROXY_DAV_UNSUPPORTED_TYPE] = {415, NULL},
    };
    if (error == DRIVE_PROXY_NO_CHILD) {
        char path[sizeof c->path], text[sizeof c->path + 38];
        if (peerapi_drive_path(path, sizeof path, c->path) == 1) {
            fmt(text, sizeof text, "%s %.*s", responses[error].text, (int)strcspn(path, "/"), path);
            peerapi_error(c, responses[error].status, text);
            return;
        }
    }
    unsigned status = responses[error].status;
    const char *body = responses[error].text;
    if (error == DRIVE_PROXY_INVALID_PEER || error == DRIVE_PROXY_UNSUPPORTED_EXPECT ||
        error == DRIVE_PROXY_BAD_REQUEST)
        c->browser = 0;
    if (error >= DRIVE_PROXY_DAV_BAD_REQUEST && error != DRIVE_PROXY_DAV_OPTIONS) {
        body = http1_reason(status);
        peerapi_reply(c, status, "text/plain; charset=utf-8", body, strlen(body));
    } else if (!body) {
        peerapi_reply(c, status, NULL, "", 0);
    } else if (error == DRIVE_PROXY_BAD_REQUEST || error == DRIVE_PROXY_HEADER_LIMIT) {
        peerapi_reply(c, status, "text/plain; charset=utf-8", body, strlen(body));
    } else {
        peerapi_error(c, status, body);
    }
}

int peerapi_drive_feed(struct peerapi_conn *c, int result)
{
    struct peerapi_drive *d = c->drive;
    if (!c->drive_request)
        return 0;
    if (d && (d->collection || d->cached_status) && d->interim) {
        static const char reply[] = "HTTP/1.1 100 Continue\r\n\r\n";
        d->interim = 0;
        if (conn_write(&c->stream, reply, sizeof reply - 1) != (ssize_t)(sizeof reply - 1)) {
            peerapi_close(c);
            return 1;
        }
    }
    if (d && d->collection)
        return peerapi_drive_collection_feed(d, result);
    if (c->drive_status || result == HTTP1_ERROR) {
        drive_error(c, c->drive_status ? c->drive_status : DRIVE_PROXY_BAD_REQUEST);
        return 1;
    }
    if (d && d->cached_status && result == HTTP1_DONE) {
        const char *type = d->cached_status == 207 ? "text/xml; charset=utf-8" : NULL;
        peerapi_reply(c, d->cached_status, type, d->download.data, d->download.used);
        return 1;
    }
    if (!d || !d->started)
        return 0;
    if (peerapi_drive_io_uploaded(d, result))
        peerapi_close(c);
    else
        peerapi_drive_io_start(d);
    return 1;
}

void peerapi_drive_close(struct peerapi_conn *c)
{
    struct peerapi_drive *d = c->drive;
    if (d) {
        peerapi_drive_cache_cancel(d);
        conn_close(&d->child);
        drive_collection_close(d->collection);
        d->peer = NULL;
        c->drive = NULL;
    }
}

/* Present the local Taildrive namespace and select the PeerAPI upstream.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/path.h"
#include "base/url.h"
#include "conn/conn.h"
#include "drive/drive_collection.h"
#include "netmap/netmap.h"
#include "netmap/netmap_grants.h"
#include "peerapi/peerapi.h"
#include "peerapi/peerapi_drive.h"
#include "peerapi/peerapi_drive_internal.h"
#include "peerapi/peerapi_drive_policy.h"
#include "peerapi/peerapi_internal.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum {
    DRIVE_PEER_NAME_MAX = 256,
};
/* The single discovery slot owns this snapshot until its response closes. */
static struct drive_peer_listing {
    uint32_t offsets[NETMAP_MAX_PEERS];
    char names[NETMAP_MAX_PEERS * DRIVE_PEER_NAME_MAX];
    char domain[DRIVE_PEER_NAME_MAX];
} peerapi_drive_listing;

int peerapi_drive_access(const struct netmap *map)
{
    return map && netmap_node_has_cap(map, netmap_self(map), "drive:access");
}

/* The accessor acts with this node's identity, so only this node may use it: its own tailnet
 * addresses, or loopback. A LAN host routed through a subnet router or a peer is refused. */
struct conn *peerapi_drive_accept(struct conn_listener *listener, const struct netaddr *peer)
{
    (void)listener;
    const struct netmap *map = peerapi_current_map();
    if (!peerapi_drive_access(map) ||
        (!netaddr_is_loopback(peer) && netmap_source_node(map, peer) != netmap_self(map)))
        return CONN_REFUSE;
    struct peerapi_conn *c = peerapi_slot(NULL);
    if (!c)
        return CONN_REFUSE;
    struct conn *stream = peerapi_start(c, peer, loop_now() + PEERAPI_HEADER_MS);
    c->drive_local = c->drive_request = 1;
    return stream;
}

static int advertised(const struct netmap *map, const struct nm_node *peer)
{
    struct netaddr addr;
    return netmap_peer_online(peer) && netmap_peerapi(map, peer, &addr) &&
        netmap_grants_has_any_address(map, peer, "tailscale.com/cap/drive-sharer");
}

static const struct nm_node *find_peer(const struct netmap *map, const char *child)
{
    for (const struct nm_node *p = netmap_first_peer(map); p; p = netmap_next_peer(map, p)) {
        char name[256], host[64];
        netmap_display_names(map, p, name, host);
        if (!strcmp(name, child))
            return p;
    }
    return NULL;
}

static void insert_peer(unsigned count, uint32_t offset, const char *name)
{
    struct drive_peer_listing *listing = &peerapi_drive_listing;
    uint32_t *at = &listing->offsets[count];
    while (at > listing->offsets && strcmp(listing->names + at[-1], name) > 0) {
        *at = at[-1];
        at--;
    }
    *at = offset;
}

static int list_peers(struct peerapi_drive *d, const struct netmap *map, const char *domain)
{
    struct drive_peer_listing *listing = &peerapi_drive_listing;
    if (fmt_copy(listing->domain, sizeof listing->domain, domain) >= sizeof listing->domain)
        return -1;
    uint32_t used = 0;
    for (const struct nm_node *p = netmap_first_peer(map); p; p = netmap_next_peer(map, p)) {
        if (!advertised(map, p))
            continue;
        char name[DRIVE_PEER_NAME_MAX], host[64];
        netmap_display_names(map, p, name, host);
        if (d->peers_listed >= NETMAP_MAX_PEERS)
            return -1;
        size_t len = strlen(name) + 1;
        memcpy(listing->names + used, name, len);
        insert_peer(d->peers_listed++, used, name);
        used += (uint32_t)len;
    }
    return 0;
}

int peerapi_drive_next_peer(struct peerapi_drive *d, char *path, size_t cap)
{
    if (d->next_peer == d->peers_listed)
        return 0;
    const struct drive_peer_listing *listing = &peerapi_drive_listing;
    const char *name = listing->names + listing->offsets[d->next_peer++];
    const char *domain = listing->domain;
    return fmt(path, cap, "/%s%s%s", domain, *domain ? "/" : "", name) < cap ? 1 : -1;
}

static enum drive_proxy_error list_collection(struct peerapi_drive *d, const char *path,
                                              const char *domain, const char *depth)
{
    int infinite = !*depth || !strcmp(depth, "infinity");
    int list = infinite || !strcmp(depth, "1");
    if (!list && strcmp(depth, "0") != 0)
        return DRIVE_PROXY_DAV_BAD_REQUEST;
    const struct netmap *map = peerapi_current_map();
    struct drive_proxy_queue *q = &d->upload;
    q->used = 0;
    int root = !*path, tailnet = *domain && !strcmp(path, domain);
    if (root ? peerapi_drive_queue_push(q, "", 1) : peerapi_drive_collection_add(q, path))
        return DRIVE_PROXY_HEADER_LIMIT;
    if (root && *domain && list && peerapi_drive_collection_add(q, domain))
        return DRIVE_PROXY_HEADER_LIMIT;
    if (((list && (tailnet || (root && !*domain))) || (root && infinite)) &&
        list_peers(d, map, domain))
        return DRIVE_PROXY_HEADER_LIMIT;
    return peerapi_drive_collection_open(d);
}

static enum drive_proxy_error delegate(struct peerapi_conn *c, const struct nm_node *peer,
                                       const char *path, const struct drive_proxy_path *parts)
{
    if (!peer)
        return DRIVE_PROXY_NOT_FOUND;
    struct netaddr addr;
    if (!UTS_HAS_PEERAPICLIENT || !netmap_peerapi(peerapi_current_map(), peer, &addr))
        return DRIVE_PROXY_BAD_GATEWAY;
    struct peerapi_drive *d = peerapi_drive_reserve(c, peer);
    if (!d)
        return DRIVE_PROXY_BUSY;
    char host[NETADDR_PORT_TEXT_MAX], target[DRIVE_PROXY_HEAD] = PEERAPI_DRIVE_PREFIX;
    const size_t base = sizeof PEERAPI_DRIVE_PREFIX - 1;
    if (netaddr_format_port(&addr, host, sizeof host) >= sizeof host ||
        peerapi_drive_escape(target + base, sizeof target - base, parts->relative, 1) ||
        peerapi_drive_href_prefix(d->peer->path, sizeof d->peer->path, path))
        return DRIVE_PROXY_HEADER_LIMIT;
    return peerapi_drive_forward(d, &addr, host, target, parts);
}

static enum drive_proxy_error virtual_method(const struct peerapi_conn *c)
{
    const char *method = c->method;
    if (!strcmp(method, "OPTIONS"))
        return DRIVE_PROXY_DAV_OPTIONS;
    if (!strcmp(method, "MKCOL"))
        return c->parser.has_length && c->parser.remaining ? DRIVE_PROXY_DAV_UNSUPPORTED_TYPE
                                                           : DRIVE_PROXY_DAV_CREATED;
    if (!strcmp(method, "LOCK"))
        return DRIVE_PROXY_LOCK_ROOT;
    if (!strcmp(method, "GET") || !strcmp(method, "HEAD") || !strcmp(method, "POST") ||
        !strcmp(method, "DELETE") || !strcmp(method, "PUT"))
        return DRIVE_PROXY_DAV_METHOD;
    if (!strcmp(method, "UNLOCK"))
        return DRIVE_PROXY_DAV_CONFLICT;
    return DRIVE_PROXY_DAV_BAD_REQUEST;
}

static int virtual_exists(const struct netmap *map, const char *domain, char *path)
{
    path_clean(path);
    const char *name = path + strspn(path, "/");
    size_t n = strlen(domain);
    if (n && !strncmp(name, domain, n) && (!name[n] || name[n] == '/'))
        name += n + (name[n] == '/');
    return !*name || find_peer(map, name);
}

static enum drive_proxy_error virtual_copy_move(const struct peerapi_conn *c,
                                                const struct netmap *map, const char *domain,
                                                const char *depth)
{
    char dest[sizeof c->path], source[sizeof c->path];
    unsigned status = peerapi_drive_destination_path(dest, sizeof dest,
                                                     peerapi_drive_request_header(c, "destination"),
                                                     peerapi_drive_request_header(c, "host"));
    if (status == 400 || url_unescape(source, sizeof source, c->path))
        return DRIVE_PROXY_DAV_BAD_REQUEST;
    if (status == 502 || !*dest)
        return DRIVE_PROXY_DAV_BAD_GATEWAY;
    if (!strcmp(dest, source))
        return DRIVE_PROXY_DAV_FORBIDDEN;
    int copy = !strcmp(c->method, "COPY");
    if (*depth && strcmp(depth, "infinity") != 0 && !(copy && !strcmp(depth, "0")))
        return DRIVE_PROXY_DAV_BAD_REQUEST;
    const char *overwrite = peerapi_drive_request_header(c, "overwrite");
    if ((copy ? !strcmp(overwrite, "F") : strcmp(overwrite, "T") != 0) &&
        virtual_exists(map, domain, dest))
        return DRIVE_PROXY_DAV_PRECONDITION_FAILED;
    return DRIVE_PROXY_DAV_FORBIDDEN;
}

enum drive_proxy_error peerapi_drive_local_route(struct peerapi_conn *c, const char *depth)
{
    char path[sizeof c->path], child[sizeof c->path];
    if (*c->path != '/' || peerapi_drive_clean(path, sizeof path, c->path))
        return DRIVE_PROXY_BAD_REQUEST;
    const struct netmap *map = peerapi_current_map();
    if (!peerapi_drive_access(map))
        return DRIVE_PROXY_NOT_FOUND;
    if (peerapi_drive_write_method(c->method) && strcmp(c->method, "LOCK") != 0 &&
        strcmp(c->method, "UNLOCK") != 0)
        peerapi_drive_cache_invalidate();
    const char *domain = netmap_domain(map);
    const char *name = path;
    bool outside_domain = false;
    if (*domain && *path) {
        size_t n = strcspn(path, "/");
        outside_domain = n != strlen(domain) || memcmp(path, domain, n) != 0;
        name += n + (path[n] != 0);
    }
    size_t n = strcspn(name, "/");
    memcpy(child, name, n);
    child[n] = 0;
    const char *relative = name + n;
    int propfind = !strcmp(c->method, "PROPFIND");
    int dav = propfind || !strcmp(c->method, "LOCK");
    int deep = !strcmp(depth, "1") || !strcmp(depth, "infinity");
    const struct nm_node *peer = n ? find_peer(map, child) : NULL;
    if (n && (!dav || *relative || deep)) {
        char cache_path[sizeof path];
        int cacheable = propfind && !drive_propfind_key(cache_path, sizeof cache_path, path);
        if (cacheable) {
            enum drive_proxy_error cached = peerapi_drive_cache_lookup(c, cache_path, depth);
            if (cached || c->drive)
                return cached;
        }
        char prefix[sizeof path];
        fmt(prefix, sizeof prefix, "%.*s", (int)(relative - path), path);
        const struct drive_proxy_path parts = {child, relative, *domain != 0};
        enum drive_proxy_error error = delegate(c, peer, prefix, &parts);
        if (!error && cacheable)
            peerapi_drive_cache_begin(c->drive, cache_path, depth);
        return error;
    }
    /* As the reference's compositedav, a request deep enough to reach a peer is routed by
     * its second segment alone; only the levels served here must sit under the domain. */
    if (outside_domain)
        return DRIVE_PROXY_DAV_NOT_FOUND;
    if (!strcmp(c->method, "PROPPATCH")) {
        char href[sizeof c->path];
        if (url_unescape(href, sizeof href, c->path))
            return DRIVE_PROXY_DAV_BAD_REQUEST;
        struct peerapi_drive *d = peerapi_drive_reserve(c, NULL);
        if (!d)
            return DRIVE_PROXY_BUSY;
        d->upload.used = 0;
        if (peerapi_drive_queue_push(&d->upload, href, strlen(href) + 1))
            return DRIVE_PROXY_HEADER_LIMIT;
        return peerapi_drive_collection_open(d);
    }
    if (propfind) {
        if (n && !peer)
            return DRIVE_PROXY_DAV_NOT_FOUND;
        struct peerapi_drive *d = peerapi_drive_reserve(c, NULL);
        if (!d)
            return DRIVE_PROXY_BUSY;
        return list_collection(d, path, domain, depth);
    }
    if (!strcmp(c->method, "COPY") || !strcmp(c->method, "MOVE"))
        return virtual_copy_move(c, map, domain, depth);
    return virtual_method(c);
}

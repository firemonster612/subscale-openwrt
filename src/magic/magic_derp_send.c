/* magicsock's DERP sends: the region a packet goes to, dialed on demand, and the latest
 * WireGuard handshake held while that region connects.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/key.h"
#include "base/loop.h"
#include "derp/derpconn.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_derp_region_internal.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "wg/wg.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct region *send_region(uint16_t id, const struct node_public *peer)
{
    /* A peer-supplied address at the DERP magic address names a region but no node:
     * nothing to send to, as the reference's DERP server drops a frame for no key. */
    if (!peer)
        return NULL;
    /* Submit earlier WireGuard packets before sending to the peer over DERP. */
    magic_flush();
    struct region *r = magic_derp_find(id);
    if (!r) {
        /* A learned route is usable only while its region is connected: Go drops the
         * route when that DERP connection closes (removeDerpPeerRoute). */
        struct region *learned = magic_derp_find(magic_peer_derp_route(peer));
        if (learned && magic_derp_region_live(learned))
            r = learned;
    }
    return r ? r : magic_derp_connect_region(id);
}
/* EIO means the writer accepted this request and failed. The one-slot
 * handshake queue below always admits a new handshake, evicting the old one. */
static int derp_sent(int rc)
{
    if (!rc || errno == EIO)
        metric_inc(DERP_SEND_QUEUED);
    return rc;
}

void magic_derp_send_pending(struct region *r)
{
    unsigned pending = r->pending_len;
    r->pending_len = 0;
    if (pending)
        (void)derpconn_send(magic_derp_conn(r), &r->pending_peer, r->pending, pending);
}
int magic_derp_send(uint16_t region, const struct node_public *peer, const uint8_t *p, size_t n)
{
    struct region *r = send_region(region, peer);
    if (!r) {
        metric_inc(DERP_SEND_NO_REGION);
        return -1;
    }
    r->last_write = loop_now();
    if (!magic_derp_region_live(r) && wg_is_handshake(p, n) && n <= sizeof r->pending) {
        if (r->pending_len)
            metric_inc(DERP_SEND_DROPPED);
        metric_inc(DERP_SEND_QUEUED);
        r->pending_peer = *peer;
        memcpy(r->pending, p, n);
        r->pending_len = (uint8_t)n;
        return 0;
    }
    if (!magic_derp_region_live(r)) {
        errno = ENOTCONN;
        return -1;
    }
    return derp_sent(derpconn_send(magic_derp_conn(r), peer, p, n));
}
int magic_derp_send_large(uint16_t region, const struct node_public *peer, size_t n,
                          derpconn_producer *produce, void *ctx)
{
    struct region *r = send_region(region, peer);
    if (!r || !magic_derp_region_live(r)) {
        if (!r)
            metric_inc(DERP_SEND_NO_REGION);
        errno = ENOTCONN;
        return -1;
    }
    r->last_write = loop_now();
    return derp_sent(derpconn_send_large(magic_derp_conn(r), peer, n, produce, ctx));
}

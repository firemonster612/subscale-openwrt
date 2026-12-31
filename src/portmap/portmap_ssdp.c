/* SSDP discovery responses: which UPnP Internet Gateway Devices answered, kept in
 * Go's order. Protocol behavior ported from Tailscale net/portmapper.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/lit.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int meta_header(void *ctx, const char *name, const char *value)
{
    struct portmap_meta *m = ctx;
    char *out = NULL;
    size_t cap = 0;
    if (!strcmp(name, "location")) {
        out = m->location;
        cap = sizeof m->location;
    }
    if (!strcmp(name, "usn")) {
        out = m->usn;
        cap = sizeof m->usn;
    }
    if (!strcmp(name, "server")) {
        out = m->server;
        cap = sizeof m->server;
    }
    if (!out)
        return 0;
    if (*out || strlen(value) >= cap)
        return -1;
    memcpy(out, value, strlen(value) + 1);
    return 0;
}
int portmap_ssdp_parse(const uint8_t *b, size_t n, struct portmap_meta *m)
{
    *m = (struct portmap_meta){0};
    struct http1 http;
    size_t used;
    http1_init(&http, meta_header, NULL, m);
    int rc = http1_feed(&http, b, n, &used);
    if (rc == HTTP1_MORE)
        rc = http1_feed(&http, NULL, 0, &used);
    return rc == HTTP1_DONE && memmem(b, n, LIT(":InternetGatewayDevice:")) ? 0 : -1;
}
void portmap_ssdp(struct portmap_state *p, const struct portmap_meta *m, const uint8_t *b, size_t n)
{
    portmap_trace_discovery(p, m, b, n);
    p->probe.protocols |= PORTMAP_UPNP;
    p->upnp_seen_at = loop_now();
    unsigned i = 0;
    while (i < p->nmeta &&
           (strcmp(p->upnp.metas[i].location, m->location) != 0 ||
            strcmp(p->upnp.metas[i].server, m->server) != 0))
        i++;
    if (i < p->nmeta) {
        if (strcmp(p->upnp.metas[i].usn, m->usn) >= 0)
            return;
    } else {
        if (i == PORTMAP_METAS)
            return;
        p->nmeta++;
    }
    /* Stable Go order: descending USN, then location, then server. */
    while (i) {
        struct portmap_meta *prev = &p->upnp.metas[i - 1];
        int order = strcmp(prev->usn, m->usn);
        if (!order)
            order = -strcmp(prev->location, m->location);
        if (!order)
            order = -strcmp(prev->server, m->server);
        if (order >= 0)
            break;
        p->upnp.metas[i] = *prev;
        i--;
    }
    p->upnp.metas[i] = *m;
}
#ifndef UTS_OMIT_CLIENTMETRICS
void portmap_ssdp_commit(struct portmap_state *p)
{
    size_t bytes = p->nmeta * sizeof p->upnp.metas[0];
    if (!bytes)
        return;
    uint8_t digest[sizeof p->upnp.previous_metas_sha256];
    crypto_sha256(digest, p->upnp.metas, bytes);
    if (p->nmeta == p->previous_nmeta &&
        !memcmp(p->upnp.previous_metas_sha256, digest, sizeof digest))
        return;
    memcpy(p->upnp.previous_metas_sha256, digest, sizeof digest);
    p->previous_nmeta = p->nmeta;
    metric_inc(PORTMAP_UPNP_META);
}
#endif

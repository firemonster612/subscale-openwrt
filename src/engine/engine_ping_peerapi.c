/* One HEAD / to a peer's PeerAPI over the tailnet, the round trip of
 * LocalBackend.pingPeerAPI: 200 succeeds, any other status is "HTTP status <status>".
 * Ported from Tailscale ipn/ipnlocal/local.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_ping_peerapi.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include <stddef.h>
#include <string.h>
#include <sys/types.h>

static void finish(struct engine_peerapi_probe *p, const char *err)
{
    void (*done)(struct engine_peerapi_probe *, const char *) = p->done;
    engine_peerapi_probe_cancel(p);
    done(p, err);
}
/* The status line is enough: a HEAD answer has no body to read. */
static void status_line(struct engine_peerapi_probe *p)
{
    char *eol = memchr(p->text, '\n', p->len);
    if (!eol)
        return;
    *eol = 0;
    if (eol > p->text && eol[-1] == '\r')
        eol[-1] = 0;
    const char *status = strchr(p->text, ' ');
    if (strncmp(p->text, LIT("HTTP/1.")) != 0 || !status) {
        finish(p, "malformed HTTP response");
        return;
    }
    status++;
    if (!strncmp(status, LIT("200")) && (!status[3] || status[3] == ' ')) {
        finish(p, NULL);
        return;
    }
    char err[sizeof p->text + 16];
    fmt(err, sizeof err, "HTTP status %s", status);
    finish(p, err);
}
static void ready(struct conn *c, unsigned events)
{
    struct engine_peerapi_probe *p = container_of(c, struct engine_peerapi_probe, conn);
    if (!p->sent && events & CONN_OUT) {
        if (conn_write(c, p->text, p->len) != (ssize_t)p->len) {
            finish(p, "PeerAPI request write failed");
            return;
        }
        p->sent = 1;
        p->len = 0;
    }
    if (p->sent && events & (CONN_IN | CONN_HUP)) {
        ssize_t n = conn_read(c, p->text + p->len, sizeof p->text - 1 - p->len);
        if (n > 0) {
            p->len += (size_t)n;
            status_line(p);
            if (p->active && p->len == sizeof p->text - 1)
                finish(p, "malformed HTTP response");
            return;
        }
    }
    if (events & CONN_HUP)
        finish(p, "PeerAPI connection closed");
}
void engine_peerapi_probe(struct engine_peerapi_probe *p, const struct netaddr *base,
                          void (*done)(struct engine_peerapi_probe *p, const char *err))
{
    char host[64];
    netaddr_format_port(base, host, sizeof host);
    memset(p, 0, sizeof *p);
    p->done = done;
    p->active = 1;
    p->conn.ready = ready;
    p->len = fmt(p->text, sizeof p->text,
                 "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Go-http-client/1.1\r\n\r\n", host);
    if (conn_dial(&p->conn, base))
        finish(p, "PeerAPI dial failed");
}
void engine_peerapi_probe_cancel(struct engine_peerapi_probe *p)
{
    if (p->active)
        conn_close(&p->conn);
    p->active = 0;
}

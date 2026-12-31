/* Render magicsock's current DERP and peer paths as the PeerAPI debug page.
 * After Tailscale wgengine/magicsock/debughttp.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/html.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "magic/magic_debug.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include <stdint.h>
#include <string.h>

static void age(char out[FMT_DURATION_MAX], uint64_t now, uint64_t then)
{
    if (then)
        fmt_duration(out, FMT_DURATION_MAX, ((int64_t)now - (int64_t)then) * 1000000);
    else
        fmt_copy(out, FMT_DURATION_MAX, "-");
}

static void show_derp(struct html_buf *w, const struct netmap *m, uint64_t now)
{
    html_format(w, "<h2 id=derp><a href=#derp>#</a> DERP</h2><ul>");
    for (const struct nm_region *r = netmap_regions(m); r; r = netmap_next(m, r)) {
        uint16_t id = netmap_u16(r->region_id);
        uint64_t written = magic_derp_activity(id, MAGIC_DERP_WRITE);
        if (!written)
            continue;
        char last[FMT_DURATION_MAX];
        age(last, written + (now - written + 500) / 1000 * 1000, written);
        html_format(w, "<li>%s %u - ", id == magic_preferred_derp() ? "🏠" : "", id);
        html_buf_escape(w, netmap_string(m, r->code), r->code.len);
        html_format(w, ": write %s ago</li>\n", last);
    }
    html_format(w, "</ul>\n");
}

static void show_learned(struct html_buf *w)
{
    html_format(w, "<h2 id=ipport><a href=#ipport>#</a> ip:port to endpoint</h2><ul>");
    for (const struct path *p = magic_path_next(NULL); p; p = magic_path_next(p)) {
        char key[KEY_NODE_SHORT_MAX];
        key_node_short(key, &p->node);
        for (size_t i = 0; i < PATH_EPS; i++) {
            const struct ep *e = &p->eps[i];
            if (!e->addr.family || !e->heard)
                continue;
            char address[NETADDR_PORT_TEXT_MAX];
            netaddr_format_port(&e->addr, address, sizeof address);
            html_format(w, "<li>%s: <a href='#%s'>[%s]</a></li>\n", address, key, key);
        }
    }
    html_format(w, "</ul>\n");
}

static void show_candidates(struct html_buf *w, const struct path *p, uint64_t now)
{
    html_format(w, "<p>Endpoints:</p><ul>");
    for (size_t i = 0; i < PATH_EPS; i++) {
        const struct ep *e = &p->eps[i];
        if (!e->addr.family)
            continue;
        char address[NETADDR_PORT_TEXT_MAX], last[FMT_DURATION_MAX], heard[FMT_DURATION_MAX];
        netaddr_format_port(&e->addr, address, sizeof address);
        if (!p->best.addr.vni && netaddr_equal(&p->best.addr.ap, &e->addr))
            html_format(w, "<li><b>%s</b>: (best)<ul>", address);
        else
            html_format(w, "<li>%s: ...<ul>", address);
        age(last, now, e->last_ping);
        age(heard, now, e->last_got_ping);
        html_format(w, "<li>lastPing: %s ago</li>\n<li>disco-learned-at: %s%s</li>\n</ul></li>\n",
                    last, heard, e->last_got_ping ? " ago" : "");
    }
    html_format(w, "</ul>");
}

static void show_path(struct html_buf *w, const struct path *p, uint64_t now)
{
    char address[MAGIC_ADDR_TEXT], latency[FMT_DURATION_MAX], trust[FMT_DURATION_MAX];
    if (p->best.addr.ap.family)
        magic_addr_format(&p->best.addr, address);
    else
        fmt_copy(address, sizeof address, "invalid AddrPort");
    fmt_duration(latency, sizeof latency, (int64_t)p->best.latency_us * 1000);
    if (p->trust_until)
        age(trust, p->trust_until, now);
    else
        fmt_copy(trust, sizeof trust, "-");
    html_format(w, "<p>Best: <b>%s@%s+%u</b> (for %s)</p>\n", address, latency, p->best.mtu, trust);
    char sent[FMT_DURATION_MAX], ping[FMT_DURATION_MAX];
    age(sent, now, p->last_send_ext);
    age(ping, now, p->last_full_ping);
    html_format(w,
                "<p>heartbeating: %s</p>\n<p>lastSend: %s ago</p>\n<p>lastFullPing: %s ago</p>\n",
                p->heartbeat_at ? "true" : "false", sent, ping);
    show_candidates(w, p, now);
}

void magic_debug_page(struct html_buf *w)
{
    const struct netmap *m = magic_netmap();
    uint64_t now = loop_now();
    html_format(w, "<h1>magicsock</h1>");
    show_derp(w, m, now);
    show_learned(w);
    html_format(w, "<h2 id=bykey><a href=#bykey>#</a> endpoints by key</h2>");
    if (!m)
        return;
    for (const struct nm_node *peer = netmap_first_peer(m); peer;
         peer = netmap_next_peer(m, peer)) {
        const struct node_public *node = netmap_node_key(peer);
        char key[KEY_NODE_SHORT_MAX];
        key_node_short(key, node);
        const char *name = netmap_string(m, peer->name);
        const char *dot = strchr(name, '.');
        const struct nm_hostinfo *info = netmap_at(m, peer->hostinfo);
        html_format(w, "<h3 id=%s><a href='#%s'>[%s]</a> - ", key, key, key);
        if (dot)
            html_buf_escape(w, name, (size_t)(dot - name));
        else if (info)
            html_buf_escape(w, netmap_string(m, info->hostname), info->hostname.len);
        html_format(w, "</h3>\n");
        const struct path *p = magic_path_find(node);
        if (p && p->last_used)
            show_path(w, p, now);
    }
}

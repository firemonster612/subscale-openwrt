/* Publish PeerAPI service ports and own their connection listeners.
 * Port selection follows ipn/ipnlocal/peerapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "peerapi/peerapi.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "peerapi/peerapi_internal.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct conn_listener peerapi_bound[PEERAPI_LISTENERS];
/* A listener the last peerapi_reconfig wanted failed to bind. */
static uint8_t peerapi_bind_failed;
#ifndef UTS_OMIT_APPCONNECTORS
static const struct peerapi_appc *peerapi_appc;

void peerapi_set_appc(const struct peerapi_appc *appc)
{
    peerapi_appc = appc;
}

int peerapi_appc_offering(void)
{
    return peerapi_appc && peerapi_appc->offering();
}

void peerapi_appc_observe(const uint8_t *msg, size_t len)
{
    if (peerapi_appc)
        peerapi_appc->observe(msg, len);
}
#endif

/* IEEE CRC32 of the last three IP bytes, with no writable lookup table. */
static uint16_t listener_port(const struct netaddr *ip, unsigned attempt)
{
    const uint8_t *p = ip->ip + (ip->family == AF_INET ? 1 : 13);
    uint32_t crc = UINT32_MAX;
    for (unsigned i = 0; i < 3; i++) {
        crc ^= (uint8_t)(p[i] + (i ? 0 : attempt));
        for (unsigned bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1)));
    }
    return (uint16_t)(32768u | ~crc);
}
static int bind_listener(struct conn_listener *l)
{
    l->accept = peerapi_accept;
    l->unfiltered = 1;
    /* With a TUN, peers still reach PeerAPI through netstack, never the host's
     * firewall (wgengine/netstack shouldProcessInbound); without netstack, the kernel. */
    l->mode = CONN_LISTEN_HOST_AND_NETSTACK;
    for (unsigned attempt = 0; attempt < 6; attempt++) {
        l->addr.port = attempt == 5 ? 0 : listener_port(&l->addr, attempt);
        if (!conn_listen(l))
            return 0;
    }
    log_printf("peerapi: bind: %s", go_errno_text(errno));
    return -1;
}
void peerapi_listeners(void (*fn)(struct conn_listener *l))
{
    for (unsigned i = 0; i < PEERAPI_LISTENERS; i++)
        if (conn_listening(&peerapi_bound[i]))
            fn(&peerapi_bound[i]);
}
static const struct conn_listener_set peerapi_set = {peerapi_bound, PEERAPI_LISTENERS,
                                                     bind_listener};
int peerapi_server_reconfig(const struct netmap *map)
{
    int result = conn_listen_self(&peerapi_set, map);
    peerapi_bind_failed = (result & CONN_LISTEN_FAILED) != 0;
    return result & CONN_LISTEN_CHANGED;
}
int peerapi_retry_pending(void)
{
    return peerapi_bind_failed;
}
void peerapi_services(struct json_w *w, const struct ipn_prefs *prefs)
{
    (void)prefs;
    json_key(w, "Services");
    json_arr(w);
    for (unsigned i = 0; i <= PEERAPI_LISTENERS; i++) {
        if (i < PEERAPI_LISTENERS && !conn_listening(&peerapi_bound[i]))
            continue;
        json_obj(w);
        const char *proto = "peerapi-dns-proxy";
        if (i < PEERAPI_LISTENERS)
            proto = peerapi_bound[i].addr.family == AF_INET ? "peerapi4" : "peerapi6";
        json_key_str(w, "Proto", proto);
        json_key_u64(w, "Port", i == PEERAPI_LISTENERS ? 1 : peerapi_bound[i].addr.port);
        json_obj_end(w);
    }
    json_arr_end(w);
}

uint16_t peerapi_port(const struct netaddr *ip)
{
    for (unsigned i = 0; i < PEERAPI_LISTENERS; i++)
        if (conn_listening(&peerapi_bound[i]) && peerapi_bound[i].addr.family == ip->family &&
            !memcmp(peerapi_bound[i].addr.ip, ip->ip, netaddr_ip_len(ip->family)))
            return peerapi_bound[i].addr.port;
    return 0;
}
void peerapi_urls(struct json_w *w)
{
    unsigned count = 0;
    for (unsigned family = 0; family < 2; family++) {
        for (unsigned i = 0; i < PEERAPI_LISTENERS; i++) {
            if (!conn_listening(&peerapi_bound[i]) ||
                peerapi_bound[i].addr.family != (family ? AF_INET6 : AF_INET))
                continue;
            if (!count++)
                json_arr(w);
            char addr[NETADDR_PORT_TEXT_MAX], url[64];
            netaddr_format_port(&peerapi_bound[i].addr, addr, sizeof addr);
            fmt(url, sizeof url, "http://%s", addr);
            json_str(w, url, strlen(url));
        }
    }
    if (count)
        json_arr_end(w);
    else
        json_null(w);
}

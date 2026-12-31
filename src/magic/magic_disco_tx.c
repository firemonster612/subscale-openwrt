/* magicsock disco transmit: seals one disco message and sends it over UDP, a peer
 * relay (Geneve) or DERP, streaming large pings over DERP. Ported from Tailscale
 * wgengine/magicsock (magicsock.go sendDiscoMessage, endpoint.go sendDiscoPing).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "crypto/crypto.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Every message but large pings is sealed into tx, which holds any the parser accepts. */
static uint8_t tx[DISCO_MAX_SEALED];
/* DERP retains each large ping's seal state until the frame is written. */
struct large_ping {
    struct disco_seal_stream seal;
    uint8_t used;
};
static struct large_ping large_pings[4];

static void large_bytes(void *ctx, uint8_t *buf, size_t n, size_t offset)
{
    struct large_ping *p = ctx;
    if (!buf)
        crypto_wipe(p, sizeof *p);
    else
        disco_seal_stream_read(&p->seal, buf, n, offset);
}
static int send_large_derp(uint16_t region, const struct disco_shared *shared,
                           const struct node_public *node, const struct disco_msg *ping)
{
    struct large_ping *p = NULL;
    for (size_t i = 0; i < 4 && !p; i++)
        if (!large_pings[i].used)
            p = &large_pings[i];
    if (!p) {
        errno = EAGAIN;
        return -1;
    }
    disco_seal_stream_init(&p->seal, magic_disco_public(), shared, ping);
    p->used = 1;
    int rc = magic_derp_send_large(region, node, DISCO_PING_SIZE + ping->padding, large_bytes, p);
    if (rc)
        crypto_wipe(p, sizeof *p);
    return rc;
}
/* UDP needs one contiguous datagram. Only large disco pings touch these pages. */
static uint8_t large_udp[DISCO_MAX_PACKET];
static int send_message(const struct disco_shared *shared, const struct magic_addr *to,
                        const struct node_public *derp_node, const struct disco_msg *m)
{
    int derp = magic_is_derp(&to->ap);
    int large = m->type == DISCO_PING && m->padding > sizeof tx - DISCO_PING_SIZE;
    if (large && derp)
        return send_large_derp(to->ap.port, shared, derp_node, m);
    uint8_t *out = large ? large_udp : tx;
    int n = disco_seal(out, large ? sizeof large_udp : sizeof tx, magic_disco_public(), shared, m);
    if (n < 0) {
        static uint16_t logged; /* one bit per message type */
        uint16_t bit = (uint16_t)(1u << (m->type & 15));
        if (!(logged & bit))
            log_printf("magicsock: disco: cannot seal message type %u", (unsigned)m->type);
        logged |= bit;
        return -1;
    }
    if (derp)
        return magic_derp_send(to->ap.port, derp_node, out, (size_t)n);
    int handshake =
        m->type == DISCO_BIND_UDP_RELAY_ENDPOINT || m->type == DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER;
    return magic_addr_send(to, GENEVE_PROTOCOL_DISCO, handshake, out, (size_t)n);
}

static void count_sent(int derp, unsigned type)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    static const enum metric_id sent[] = {
        [DISCO_PING] = METRIC_DISCO_SENT_PING,
        [DISCO_PONG] = METRIC_DISCO_SENT_PONG,
        [DISCO_CALL_ME_MAYBE] = METRIC_DISCO_SENT_CMM,
        [DISCO_CALL_ME_MAYBE_VIA] = METRIC_DISCO_SENT_CMM_VIA,
        [DISCO_BIND_UDP_RELAY_ENDPOINT] = METRIC_DISCO_SENT_BIND,
        [DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER] = METRIC_DISCO_SENT_BIND_ANSWER,
        [DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST] = METRIC_DISCO_SENT_ALLOC_REQ,
        [DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE] = METRIC_DISCO_SENT_ALLOC_RES,
    };
    metric_change(DISCO_SENT_DERP, derp != 0);
    metric_change(DISCO_SENT_UDP, derp == 0);
    if (type < sizeof sent / sizeof *sent && sent[type])
        metrics_add(sent[type], 1);
}

int magic_disco_send(const struct disco_shared *shared, const struct magic_addr *to,
                     const struct node_public *derp_node, const struct disco_msg *m)
{
    int derp = magic_is_derp(&to->ap);
    metric_change(DISCO_SEND_DERP, derp != 0);
    metric_change(DISCO_SEND_UDP, derp == 0);
    int rc = send_message(shared, to, derp_node, m);
    if (!rc)
        count_sent(derp, m->type);
    return rc;
}

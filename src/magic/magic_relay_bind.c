/* The peer relay client, part two: the bind handshake with a relay server endpoint
 * and the disco pings that prove the relayed path, which then competes for bestAddr
 * below direct paths. Ported from Tailscale wgengine/magicsock (relaymanager.go
 * handshakeServerEndpoint, endpoint.go udpRelayEndpointReady).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magic_relay.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* relayHandshakeWork. path NULL: a free slot. */
struct relay_handshake {
    struct path *path;
    struct disco_public server; /* ServerDisco */
    struct disco_shared shared; /* our key shared with it */
    uint64_t lamport, deadline;
    struct magic_addr from; /* the challenge's source; family 0 before one arrives */
    uint32_t vni, gen;
    uint8_t answered, npings;
    struct relay_ping {
        uint8_t txid[DISCO_TXID_SIZE];
        uint64_t at_us;
    } pings[RELAY_PINGS];
};
static struct magic_relay_binds {
    struct relay_handshake handshakes[RELAY_HANDSHAKES];
    /* The one message the bind handshakes and probes build or open at a time. */
    struct disco_msg bind_msg;
    uint32_t handshake_gen;
} magic_relay_binds;
#define rc magic_relay_binds

static void end(struct relay_handshake *h)
{
    crypto_wipe(h, sizeof *h);
}
static struct relay_handshake *find(const struct path *p, const struct disco_public *server,
                                    const struct magic_addr *from, uint32_t vni)
{
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++) {
        struct relay_handshake *h = &rc.handshakes[i];
        if (!h->path || (p && h->path != p) || (server && !key_disco_equal(&h->server, server)) ||
            (from && (!h->from.ap.family || !magic_addr_equal(&h->from, from))) ||
            (vni && h->vni != vni))
            continue;
        return h;
    }
    return NULL;
}
/* A relay server's UDP address. The reference binds to any valid AddrPort; the
 * unspecified address and port 0 reach no server, and the DERP magic address would
 * send over DERP with no node key, which the reference's DERP server drops. */
static int bindable(const struct netaddr *a)
{
    return (a->family == AF_INET || a->family == AF_INET6) && a->port && !magic_is_derp(a) &&
        !netaddr_is_unspecified(a);
}
/* sendCallMeMaybeVia: tell the peer, over its home DERP, about the endpoint we
 * allocated, so it handshakes too. response's fields are the ones the message carries. */
static void send_call_me_maybe_via(struct path *p, struct disco_msg *response)
{
    if (!p->home_derp)
        return;
    response->type = DISCO_CALL_ME_MAYBE_VIA;
    (void)magic_disco_send(&p->shared, &(struct magic_addr){magic_derp_addr(p->home_derp), 0},
                           &p->node, response);
}
size_t magic_relay_handshakes(const struct path *p)
{
    size_t n = 0;
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++)
        n += rc.handshakes[i].path == p;
    return n;
}
void magic_relay_handshakes_stop(const struct path *p)
{
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++)
        if (rc.handshakes[i].path == p)
            end(&rc.handshakes[i]);
}
/* A slot for a handshake for p: a free one, else the oldest handshake of the path
 * holding the most, or of p when no path holds more than p (see RELAY_HANDSHAKES). */
static struct relay_handshake *take_slot(const struct path *p)
{
    const struct path *victim = p;
    size_t most = magic_relay_handshakes(p);
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++) {
        const struct path *q = rc.handshakes[i].path;
        if (!q)
            return &rc.handshakes[i];
        size_t n = magic_relay_handshakes(q);
        if (n > most) {
            most = n;
            victim = q;
        }
    }
    /* The table is full, so victim holds at least one. */
    struct relay_handshake *oldest = &rc.handshakes[0];
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++) {
        struct relay_handshake *h = &rc.handshakes[i];
        if (h->path == victim && (oldest->path != victim || (int32_t)(h->gen - oldest->gen) < 0))
            oldest = h;
    }
    log_printf("magicsock: relayManager: handshake limit (%d) reached; ending the oldest of a "
               "peer holding %zu",
               RELAY_HANDSHAKES, most);
    end(oldest);
    return oldest;
}
/* handshakeServerEndpoint's start: a Bind to every address of the endpoint in m, all
 * bindable, answered within the bind lifetime, at most 30 s. m becomes the Bind. */
static void start(struct path *p, struct disco_msg *m, uint64_t now)
{
    const struct disco_public *server = &m->relay.server_key;
    struct disco_shared shared;
    if (!p->has_disco || magic_disco_shared_key(&shared, server)) {
        crypto_wipe(&shared, sizeof shared);
        return;
    }
    struct relay_handshake *h = take_slot(p);
    h->shared = shared;
    crypto_wipe(&shared, sizeof shared);
    if (!++rc.handshake_gen)
        rc.handshake_gen++;
    h->path = p;
    h->server = *server;
    h->lamport = m->relay.lamport_id;
    h->vni = m->relay.vni;
    h->gen = rc.handshake_gen;
    int64_t life = (int64_t)m->relay.bind_lifetime / 1000000;
    if (life < 0)
        life = 0;
    else if (life > RELAY_HANDSHAKE_MAX_MS)
        life = RELAY_HANDSHAKE_MAX_MS;
    h->deadline = now + (uint64_t)life;
    /* Bind's fields lie outside the endpoint list, which stays readable meanwhile. */
    m->type = DISCO_BIND_UDP_RELAY_ENDPOINT;
    m->bind = (struct disco_bind){.vni = h->vni, .generation = h->gen};
    m->bind.remote_key = p->disco;
    for (size_t i = 0; i < m->nendpoints; i++)
        (void)magic_disco_send(&h->shared, &(struct magic_addr){m->endpoints[i], h->vni}, NULL, m);
    magic_arm(h->deadline);
}
void magic_relay_endpoint(struct path *p, struct disco_msg *msg, int allocated, uint64_t now)
{
    const struct disco_relay *se = &msg->relay;
    const struct disco_public *server = &se->server_key;
    if (key_disco_is_zero(server)) {
        log_printf("magicsock: relayManager: ignoring relay server endpoint with zero ServerDisco");
        return;
    }
    /* Servers allocate VNIs 1 to 2^24-1; 0 would read as a direct path here. */
    if (!se->vni || se->vni > GENEVE_VNI_MAX)
        return;
    size_t n = 0;
    for (size_t i = 0; i < msg->nendpoints; i++)
        if (bindable(&msg->endpoints[i]))
            msg->endpoints[n++] = msg->endpoints[i];
    msg->nendpoints = n;
    if (!n) {
        log_printf("magicsock: relayManager: ignoring relay server endpoint with no UDP address");
        return;
    }
    /* A server endpoint is its server disco key and VNI; the higher Lamport ID wins. */
    struct relay_handshake *h = find(NULL, server, NULL, se->vni);
    if (h && h->lamport >= se->lamport_id)
        return;
    if (h)
        end(h);
    h = find(p, server, NULL, 0);
    if (h && se->lamport_id <= h->lamport)
        return;
    if (h)
        end(h);
    if (allocated)
        send_call_me_maybe_via(p, msg);
    /* Rebinding the endpoint we already use could move it to another source address,
     * which the server would then drop until the new bind completes. */
    if (p->best.addr.vni == se->vni && key_disco_equal(&p->best_relay, server) &&
        now < p->trust_until)
        return;
    start(p, msg, now);
}
/* txPing: a disco ping to the peer through the relay, behind the challenge's answer
 * while the handshake still needs one. */
static void tx_ping(struct relay_handshake *h, const uint8_t *challenge)
{
    if (h->npings == RELAY_PINGS)
        return;
    struct relay_ping *s = &h->pings[h->npings++];
    random_bytes(s->txid, sizeof s->txid);
    s->at_us = loop_now_us();
    struct disco_msg *m = &rc.bind_msg;
    if (challenge) {
        uint8_t answer[DISCO_RELAY_CHALLENGE_SIZE];
        memcpy(answer, challenge, sizeof answer);
        disco_msg_reset(m, DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER);
        m->bind = (struct disco_bind){.vni = h->vni, .generation = h->gen};
        m->bind.remote_key = h->path->disco;
        memcpy(m->bind.challenge, answer, sizeof answer);
        (void)magic_disco_send(&h->shared, &h->from, NULL, m);
    }
    magic_disco_ping_msg(m, s->txid);
    (void)magic_disco_send(&h->path->shared, &h->from, NULL, m);
}
/* A BindChallenge for a handshake with this server and VNI. Servers answer only the
 * first source they see binds from, so a second challenge, or one whose source and
 * VNI another handshake already owns, is dropped. */
static void challenge(const struct magic_src *src, const struct disco_public *server,
                      const struct disco_bind *b)
{
    struct magic_addr from = {src->addr, src->vni};
    struct relay_handshake *h = find(NULL, server, NULL, src->vni);
    if (!h || h->from.ap.family || find(NULL, NULL, &from, 0))
        return;
    h->from = from;
    if (b->vni != h->vni || !key_disco_equal(&b->remote_key, &h->path->disco) || h->answered)
        return;
    tx_ping(h, b->challenge);
    h->answered = 1;
}
void magic_relay_control(const struct magic_src *src, const uint8_t *pkt, size_t n)
{
    struct disco_envelope envelope;
    if (src->derp_node || disco_envelope_parse(&envelope, pkt, n))
        return;
    const struct disco_public *sender = &envelope.sender;
    /* Only a server we are handshaking with may send these, sealed with its key. */
    const struct relay_handshake *h = find(NULL, sender, NULL, 0);
    if (!h ||
        disco_open_envelope_tap(&rc.bind_msg, &envelope, &h->shared, magic_disco_capture(), src))
        return;
    metric_inc(DISCO_RECV_UDP);
    if (rc.bind_msg.type != DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE) {
        log_printf("[unexpected] type %u packets should not come from a relay server with Geneve "
                   "control bit set",
                   (unsigned)rc.bind_msg.type);
        return;
    }
    metric_inc(DISCO_RECV_BIND_CHALLENGE);
    challenge(src, sender, &rc.bind_msg.bind);
}
/* udpRelayEndpointReady: the relay path replaces an untrusted best, an older path on
 * the same server, or anything it beats; a trusted direct path always beats it. */
static void ready(struct relay_handshake *h, uint64_t latency_us)
{
    struct path *p = h->path;
    uint64_t now = loop_now();
    uint32_t latency = latency_us > UINT32_MAX ? UINT32_MAX : (uint32_t)latency_us;
    int same = p->best.addr.vni && key_disco_equal(&p->best_relay, &h->server);
    const struct magic_quality relay = {h->from, latency, TAILCFG_SAFE_WIRE_MTU};
    if (now < p->trust_until && !same && !magic_better_addr(&relay, &p->best))
        return;
    magic_log_best(p, &h->from, TAILCFG_SAFE_WIRE_MTU, NULL);
    if (UTS_HAS_CACHENETMAP && !p->best.addr.ap.family && netmap_is_cached(magic_netmap()))
        metric_inc(CACHED_CONTACT_DIRECT);
    p->best = relay;
    p->best_relay = h->server;
    p->trust_until = now + MAGIC_TRUST_UDP_ADDR_DURATION_MS;
}
/* handleRxDiscoMsgRunLoop's Ping and Pong cases. Every relayed ping gets a pong
 * through the relay, even with no handshake for it: the peer may be probing a path
 * our side already finished. A ping after our answer means the server bound us, and
 * our earlier ping was likely dropped, so ping again. */
void magic_relay_probe(struct path *p, const struct magic_src *src, const struct disco_msg *m)
{
    struct magic_addr from = {src->addr, src->vni};
    struct relay_handshake *h = find(NULL, NULL, &from, 0);
    if (m->type == DISCO_PING) {
        struct disco_msg *out = &rc.bind_msg;
        magic_disco_pong_msg(out, m->txid, &src->addr);
        (void)magic_disco_send(&p->shared, &from, NULL, out);
        if (h && h->answered)
            tx_ping(h, NULL);
        return;
    }
    if (m->type != DISCO_PONG || !h)
        return;
    for (size_t i = 0; i < h->npings; i++)
        if (!memcmp(h->pings[i].txid, m->txid, sizeof m->txid)) {
            ready(h, loop_now_us() - h->pings[i].at_us);
            end(h);
            return;
        }
}
uint64_t magic_relay_handshakes_tick(uint64_t now)
{
    uint64_t next = UINT64_MAX;
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++) {
        struct relay_handshake *h = &rc.handshakes[i];
        if (h->path && now >= h->deadline)
            end(h);
        else if (h->path && h->deadline < next)
            next = h->deadline;
    }
    return next;
}

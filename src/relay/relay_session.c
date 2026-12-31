/* The relay server's endpoints: allocation, each client's three-way bind handshake and
 * forwarding between the two bound clients. No sockets: relay.c feeds datagrams in and
 * sends what comes back. Ported from Tailscale net/udprelay/server.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "metrics/metrics.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "proto/json_write.h"
#include "relay/relay_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* One client of an endpoint: its disco key and shared secret, where its bind handshake left it,
 * and what it sent through the relay. */
struct relay_client {
    struct disco_public key;
    struct disco_shared shared;
    uint64_t last_seen, packets, bytes;
    struct netaddr bound; /* family 0 until this client's handshake completes */
    uint32_t generation;  /* generation of an in-progress handshake, 0 for none */
};
/* serverEndpoint, 280 bytes. A zero vni marks a free slot. clients are sorted by key. owner is
 * the node key of the node that requested the session, which it counts for. */
struct relay_session {
    struct relay_client clients[2];
    struct node_public owner;
    uint64_t lamport, allocated_at;
    uint32_t vni;
};
_Static_assert(sizeof(struct relay_session) <= 280, "the plan budgets 280 bytes per session");
static struct {
    struct relay_session sessions[RELAY_SESSIONS];
    struct netaddr addrs[RELAY_ADDRS];
    size_t naddrs;
    struct disco_private disco_priv;
    struct disco_public disco_pub;
    uint8_t mac[2][RELAY_MAC_SECRET_SIZE]; /* nmac of them; mac[0] is the newest */
    uint64_t lamport, mac_at;
    uint32_t next_vni;
    uint8_t nmac, running;
} server;
enum {
    NS_PER_MS = 1000000,
    /* A bind message's body: VNI, generation, the other client's key and the challenge. */
    BIND_BODY_SIZE = 2 * sizeof(uint32_t) + DISCO_KEY_SIZE + DISCO_RELAY_CHALLENGE_SIZE,
    CHALLENGE_PACKET_SIZE =
        GENEVE_FIXED_HEADER_SIZE + DISCO_HEADER_SIZE + DISCO_MSG_HEADER_SIZE + BIND_BODY_SIZE,
    /* blakeMACFromBindMsg's input: VNI, generation and key, then the source address and its
     * port, little-endian. */
    MAC_GENERATION = sizeof(uint32_t),
    MAC_KEY = MAC_GENERATION + sizeof(uint32_t),
    MAC_ADDR = MAC_KEY + DISCO_KEY_SIZE,
    MAC_INPUT_MAX = MAC_ADDR + 16 + sizeof(uint16_t)
};
/* The one packet the server writes: a challenge. */
static uint8_t challenge_packet[CHALLENGE_PACKET_SIZE];

void relay_session_start(void)
{
    crypto_x25519_generate(server.disco_priv.b);
    key_disco_public(&server.disco_pub, &server.disco_priv);
    server.lamport = 0;
    server.next_vni = 1;
    server.nmac = 0;
    server.naddrs = 0;
    server.running = 1;
}
void relay_session_stop(void)
{
    for (size_t i = 0; i < RELAY_SESSIONS; i++)
        if (server.sessions[i].vni)
            crypto_wipe(&server.sessions[i], sizeof server.sessions[i]);
    crypto_wipe(&server.disco_priv, sizeof server.disco_priv);
    crypto_wipe(server.mac, sizeof server.mac);
    server.naddrs = 0;
    server.running = 0;
}
int relay_session_running(void)
{
    return server.running;
}
void relay_session_set_addrs(const struct netaddr *addrs, size_t n)
{
    server.naddrs = n < RELAY_ADDRS ? n : RELAY_ADDRS;
    memcpy(server.addrs, addrs, server.naddrs * sizeof *addrs);
}
static struct relay_session *find_vni(uint32_t vni)
{
    for (size_t i = 0; vni && i < RELAY_SESSIONS; i++)
        if (server.sessions[i].vni == vni)
            return &server.sessions[i];
    return NULL;
}
static bool both_bound(const struct relay_session *s)
{
    return s->clients[0].bound.family && s->clients[1].bound.family;
}
static void close_session(struct relay_session *s)
{
    metrics_relay_endpoint(both_bound(s) ? METRICS_RELAY_OPEN : METRICS_RELAY_CONNECTING,
                           METRICS_RELAY_CLOSED);
    crypto_wipe(s, sizeof *s);
}
static bool expired(const struct relay_session *s, uint64_t now)
{
    if (!both_bound(s))
        return now - s->allocated_at > RELAY_BIND_LIFETIME_MS;
    return now - s->clients[0].last_seen > RELAY_STEADY_LIFETIME_MS ||
        now - s->clients[1].last_seen > RELAY_STEADY_LIFETIME_MS;
}
void relay_session_gc(uint64_t now)
{
    for (size_t i = 0; i < RELAY_SESSIONS; i++)
        if (server.sessions[i].vni && expired(&server.sessions[i], now))
            close_session(&server.sessions[i]);
}
/* Sessions counted for node. */
static unsigned held(const struct node_public *node)
{
    unsigned n = 0;
    for (size_t i = 0; i < RELAY_SESSIONS; i++)
        n += server.sessions[i].vni && key_node_equal(&server.sessions[i].owner, node);
    return n;
}
/* Eviction order within one node: unbound before bound, then older before newer. */
static bool evicts_before(const struct relay_session *s, const struct relay_session *t)
{
    return both_bound(s) != both_bound(t) ? !both_bound(s) : s->lamport < t->lamport;
}
/* The reference has no bound, so one node's requests never refuse another's. At ours a
 * request takes a session from the node holding the most, or its own when it holds at
 * least as many as every other node, and is never refused. A node therefore loses a
 * session to another only while it holds more than that node and no fewer than any:
 * a node holding fewer sessions than the largest holder keeps all of them, and a node
 * holding one loses it only when 64 distinct nodes hold one each. */
static struct relay_session *evict(const struct node_public *requester)
{
    unsigned count[RELAY_SESSIONS], most = 0;
    for (size_t i = 0; i < RELAY_SESSIONS; i++) {
        count[i] = held(&server.sessions[i].owner);
        most = count[i] > most ? count[i] : most;
    }
    bool own = held(requester) == most;
    struct relay_session *victim = NULL;
    for (size_t i = 0; i < RELAY_SESSIONS; i++) {
        struct relay_session *s = &server.sessions[i];
        bool candidate = own ? key_node_equal(&s->owner, requester) : count[i] == most;
        if (candidate && (!victim || evicts_before(s, victim)))
            victim = s;
    }
    log_printf("relayserver: session limit reached, evicting endpoint vni=%u lamportID=%llu",
               (unsigned)victim->vni, (unsigned long long)victim->lamport);
    close_session(victim);
    return victim;
}
/* A free slot; at the bound, first forget endpoints that already expired, then evict. */
static struct relay_session *free_slot(uint64_t now, const struct node_public *requester)
{
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < RELAY_SESSIONS; i++)
            if (!server.sessions[i].vni)
                return &server.sessions[i];
        relay_session_gc(now);
    }
    return evict(requester);
}
/* getNextVNILocked: the next VNI not in use, wrapping from GENEVE_VNI_MAX to 1. */
static uint32_t next_vni(void)
{
    for (;;) {
        uint32_t vni = server.next_vni;
        server.next_vni = vni == GENEVE_VNI_MAX ? 1 : vni + 1;
        if (!find_vni(vni))
            return vni;
    }
}
/* Log why AllocateEndpoint refused, under the reference's prefix, and fail. */
static int refuse(const char *why)
{
    log_printf("relayserver: error allocating endpoint: %s", why);
    return -1;
}
/* A new endpoint for keys, its shared secrets derived before it takes a slot: at the bound,
 * taking one evicts a live endpoint, which a refused request must not cost. */
static int create(const struct disco_public keys[2], const struct node_public *owner, uint64_t now,
                  struct relay_session **out)
{
    struct disco_shared shared[2];
    if (key_disco_shared(&shared[0], &server.disco_priv, &keys[0]) ||
        key_disco_shared(&shared[1], &server.disco_priv, &keys[1])) {
        crypto_wipe(shared, sizeof shared);
        return refuse("invalid client disco key");
    }
    struct relay_session *s = *out = free_slot(now, owner);
    for (int i = 0; i < 2; i++) {
        s->clients[i].key = keys[i];
        s->clients[i].shared = shared[i];
    }
    crypto_wipe(shared, sizeof shared);
    s->owner = *owner;
    s->vni = next_vni();
    s->lamport = ++server.lamport;
    s->allocated_at = now;
    metrics_relay_endpoint(METRICS_RELAY_CLOSED, METRICS_RELAY_CONNECTING);
    char a[KEY_DISCO_SHORT_MAX], b[KEY_DISCO_SHORT_MAX];
    key_disco_short(a, &keys[0]);
    key_disco_short(b, &keys[1]);
    log_printf("relayserver: allocated endpoint vni=%u lamportID=%llu disco[0]=%s disco[1]=%s",
               (unsigned)s->vni, (unsigned long long)s->lamport, a, b);
    return 0;
}
/* AllocateEndpoint's checks, in its order; the existing endpoint for the pair is reused. */
static int allocate(const struct disco_msg *req, uint64_t now, struct relay_session **out)
{
    const struct disco_public *a = &req->relay.client_keys[0], *b = &req->relay.client_keys[1];
    if (key_disco_is_zero(a) || key_disco_is_zero(b))
        return refuse("zero client disco key");
    if (!server.naddrs)
        return refuse("server not ready, retry after 3s");
    if (key_disco_equal(a, &server.disco_pub) || key_disco_equal(b, &server.disco_pub)) {
        char key[KEY_DISCO_SHORT_MAX], why[64];
        key_disco_short(key, &server.disco_pub);
        fmt(why, sizeof why, "client disco equals server disco: %s", key);
        return refuse(why);
    }
    struct disco_public keys[2];
    key_disco_sorted_pair(keys, a, b);
    for (size_t i = 0; i < RELAY_SESSIONS; i++)
        if (server.sessions[i].vni &&
            key_disco_equal(&server.sessions[i].clients[0].key, &keys[0]) &&
            key_disco_equal(&server.sessions[i].clients[1].key, &keys[1])) {
            *out = &server.sessions[i];
            return 0;
        }
    return create(keys, &req->node_key, now, out);
}
int relay_session_allocate(const struct disco_msg *req, uint64_t now, struct disco_msg *resp)
{
    struct relay_session *s = NULL;
    if (!server.running)
        return refuse("server closed");
    if (allocate(req, now, &s))
        return -1;
    disco_msg_reset(resp, DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE);
    resp->generation = req->generation;
    resp->relay.server_key = server.disco_pub;
    resp->relay.client_keys[0] = s->clients[0].key;
    resp->relay.client_keys[1] = s->clients[1].key;
    resp->relay.lamport_id = s->lamport;
    resp->relay.vni = s->vni;
    resp->relay.bind_lifetime = (uint64_t)NS_PER_MS * RELAY_BIND_LIFETIME_MS;
    resp->relay.steady_state_lifetime = (uint64_t)NS_PER_MS * RELAY_STEADY_LIFETIME_MS;
    resp->nendpoints = server.naddrs;
    memcpy(resp->endpoints, server.addrs, server.naddrs * sizeof *server.addrs);
    return 0;
}

/* blakeMACFromBindMsg: keyed BLAKE2s-256 of the VNI, generation, invited client's key and
 * the source as netip.AddrPort.AppendBinary (address bytes, then the port little-endian). */
static void bind_mac(uint8_t out[DISCO_RELAY_CHALLENGE_SIZE],
                     const uint8_t key[RELAY_MAC_SECRET_SIZE], const struct netaddr *from,
                     const struct disco_bind *b)
{
    uint8_t in[MAC_INPUT_MAX];
    size_t ip = netaddr_ip_len(from->family);
    put_be32(in, b->vni);
    put_be32(in + MAC_GENERATION, b->generation);
    memcpy(in + MAC_KEY, b->remote_key.b, DISCO_KEY_SIZE);
    memcpy(in + MAC_ADDR, from->ip, ip);
    in[MAC_ADDR + ip] = (uint8_t)from->port;
    in[MAC_ADDR + ip + 1] = (uint8_t)(from->port >> 8);
    (void)crypto_blake2s(out, DISCO_RELAY_CHALLENGE_SIZE, key, RELAY_MAC_SECRET_SIZE, in,
                         MAC_ADDR + ip + sizeof(uint16_t));
}
/* maybeRotateMACSecretLocked: a new secret every two minutes, keeping the previous one. */
static void rotate_mac(uint64_t now)
{
    if (server.nmac && now - server.mac_at < RELAY_MAC_ROTATION_MS)
        return;
    if (server.nmac)
        memcpy(server.mac[1], server.mac[0], RELAY_MAC_SECRET_SIZE);
    server.nmac = server.nmac ? 2 : 1;
    random_bytes(server.mac[0], RELAY_MAC_SECRET_SIZE);
    server.mac_at = now;
}
/* BindUDPRelayEndpoint: answer client c of s with a challenge MACed over its address,
 * turning msg, c's bind, into that challenge. */
static const uint8_t *challenge(const struct relay_session *s, struct relay_client *c,
                                struct relay_datagram *d, struct disco_msg *msg)
{
    if (!msg->bind.generation)
        return NULL;
    c->generation = msg->bind.generation;
    msg->type = DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE;
    bind_mac(msg->bind.challenge, server.mac[0], d->from, &msg->bind);
    const struct geneve_header h = {
        .vni = s->vni, .protocol = GENEVE_PROTOCOL_DISCO, .control = 1, .vni_set = 1};
    if (geneve_encode(challenge_packet, sizeof challenge_packet, &h))
        return NULL;
    int n = disco_seal(challenge_packet + GENEVE_FIXED_HEADER_SIZE,
                       sizeof challenge_packet - GENEVE_FIXED_HEADER_SIZE, &server.disco_pub,
                       &c->shared, msg);
    if (n < 0)
        return NULL;
    d->len = GENEVE_FIXED_HEADER_SIZE + (size_t)n;
    d->to = *d->from;
    return challenge_packet;
}
/* BindUDPRelayEndpointAnswer: c's answer b, a challenge from either current secret, binds
 * client c. */
static void answer(struct relay_client *c, const struct relay_datagram *d,
                   const struct disco_bind *b)
{
    if (!c->generation || c->generation != b->generation)
        return;
    for (size_t k = 0; k < server.nmac; k++) {
        uint8_t mac[DISCO_RELAY_CHALLENGE_SIZE];
        bind_mac(mac, server.mac[k], d->from, b);
        if (!memcmp(mac, b->challenge, sizeof mac)) {
            c->bound = *d->from;
            c->last_seen = d->now;
            c->generation = 0;
            return;
        }
    }
}
/* handleSealedDiscoControlMsg: a disco message after the Geneve header, from one of the two
 * clients, for this VNI and naming the other client. Anything else is dropped silently. */
static const uint8_t *control(struct relay_session *s, struct relay_datagram *d)
{
    const uint8_t *p = d->p + GENEVE_FIXED_HEADER_SIZE;
    size_t n = d->n - GENEVE_FIXED_HEADER_SIZE;
    struct disco_envelope envelope;
    if (disco_envelope_parse(&envelope, p, n))
        return NULL;
    const struct disco_public *sender = &envelope.sender;
    int i = -1;
    if (key_disco_equal(sender, &s->clients[0].key))
        i = 0;
    else if (key_disco_equal(sender, &s->clients[1].key))
        i = 1;
    if (i < 0)
        return NULL;
    struct relay_client *c = &s->clients[i];
    /* The event loop is single-threaded; keep the 1.4 KiB message off the stack. */
    static struct disco_msg msg;
    if (disco_open_envelope(&msg, &envelope, &c->shared))
        return NULL;
    rotate_mac(d->now);
    if ((msg.type != DISCO_BIND_UDP_RELAY_ENDPOINT &&
         msg.type != DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER) ||
        msg.bind.vni != s->vni || !key_disco_equal(&msg.bind.remote_key, &s->clients[!i].key))
        return NULL;
    if (msg.type == DISCO_BIND_UDP_RELAY_ENDPOINT)
        return challenge(s, c, d, &msg);
    bool open = both_bound(s);
    answer(c, d, &msg.bind);
    if (!open && both_bound(s))
        metrics_relay_endpoint(METRICS_RELAY_CONNECTING, METRICS_RELAY_OPEN);
    return NULL;
}
/* handleDataPacket: between bound clients only, counted for the sender. */
static const uint8_t *forward(struct relay_session *s, struct relay_datagram *d)
{
    if (!both_bound(s))
        return NULL;
    for (int i = 0; i < 2; i++) {
        struct relay_client *c = &s->clients[i];
        if (!netaddr_equal(d->from, &c->bound))
            continue;
        c->last_seen = d->now;
        c->packets++;
        c->bytes += d->n;
        d->to = s->clients[!i].bound;
        d->len = d->n;
        metrics_relay_forward(d->from->family, d->to.family, d->n);
        return d->p;
    }
    return NULL;
}
const uint8_t *relay_session_input(struct relay_datagram *d)
{
    struct geneve_header h = {0};
    if (!server.running || geneve_decode(&h, d->p, d->n))
        return NULL;
    struct relay_session *s = find_vni(h.vni);
    if (!s || (h.control && h.protocol != GENEVE_PROTOCOL_DISCO))
        return NULL;
    return h.control ? control(s, d) : forward(s, d);
}

static void client_json(struct json_w *w, const struct relay_client *c)
{
    char text[64];
    size_t n = c->bound.family ? netaddr_format_port(&c->bound, text, sizeof text) : 0;
    json_obj(w);
    json_key(w, "Endpoint");
    json_str(w, text, n);
    key_disco_short(text, &c->key);
    json_key(w, "ShortDisco");
    json_str(w, text, KEY_DISCO_SHORT_MAX - 1);
    json_key_u64(w, "PacketsTx", c->packets);
    json_key_u64(w, "BytesTx", c->bytes);
    json_obj_end(w);
}
void relay_session_json(struct json_w *w)
{
    json_arr(w);
    for (size_t i = 0; i < RELAY_SESSIONS; i++) {
        const struct relay_session *s = &server.sessions[i];
        if (!s->vni)
            continue;
        json_obj(w);
        json_key_u64(w, "VNI", s->vni);
        json_key(w, "Client1");
        client_json(w, &s->clients[0]);
        json_key(w, "Client2");
        client_json(w, &s->clients[1]);
        json_obj_end(w);
    }
    json_arr_end(w);
}

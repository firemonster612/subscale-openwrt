/* Discovery payload oracles and wrapper authentication checks. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/disco.h"
#include <string.h>
static struct disco_msg msg;
static uint8_t out[DISCO_MAX_PACKET], packet[DISCO_MAX_PACKET];
/* A relay endpoint's fields from the probe's 124-byte relay input, whose client keys an
 * AllocateUDPRelayEndpointRequest takes from its start. */
static void relay_fields(struct disco_relay *r, const uint8_t *relay, uint8_t type)
{
    memcpy(r->server_key.b, relay, 32);
    memcpy(r->client_keys, relay + (type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST ? 0 : 32),
           64);
    r->lamport_id = be64(relay + 96);
    r->vni = be32(relay + 104);
    r->bind_lifetime = be64(relay + 108);
    r->steady_state_lifetime = be64(relay + 116);
}
void probe_disco_parse(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    int rc = p ? disco_parse(&msg, p, n) : -1;
    if (rc) {
        probe_err(rc == DISCO_ERR_LIMIT ? "limit" : "invalid");
        return;
    }
    int len = disco_marshal(out, sizeof(out), &msg);
    if (len < 0) {
        probe_err("invalid");
        return;
    }
    probe_hex(out, (size_t)len);
}
void probe_disco_marshal(const struct probe_req *r)
{
    const uint8_t *type = probe_fixed(r, "type", 1);
    const uint8_t *txid = probe_fixed(r, "txid", sizeof msg.txid);
    const uint8_t *node = probe_fixed(r, "node", sizeof msg.node_key);
    const uint8_t *relay = probe_fixed(r, "relay", 124);
    const uint8_t *generation = probe_fixed(r, "generation", 4);
    const uint8_t *padding = probe_fixed(r, "padding", 4);
    if (!type || !txid || !node || !relay || !generation || !padding) {
        probe_err("invalid");
        return;
    }
    memset(&msg, 0, sizeof msg);
    msg.type = *type;
    memcpy(msg.txid, txid, sizeof msg.txid);
    memcpy(msg.node_key.b, node, sizeof msg.node_key);
    msg.generation = be32(generation);
    msg.padding = be32(padding);
    if (msg.type >= DISCO_BIND_UDP_RELAY_ENDPOINT &&
        msg.type <= DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER) {
        msg.bind.vni = be32(relay);
        msg.bind.generation = be32(relay + 4);
        memcpy(msg.bind.remote_key.b, relay + 8, 32);
        memcpy(msg.bind.challenge, relay + 40, 32);
    } else
        relay_fields(&msg.relay, relay, msg.type);
    size_t n;
    const uint8_t *p = probe_field(r, "endpoints", &n);
    if (!p || n % 18) {
        probe_err("invalid");
        return;
    }
    msg.nendpoints = n / 18;
    if (msg.nendpoints <= DISCO_MAX_ENDPOINTS) {
        for (size_t i = 0; i < msg.nendpoints; i++) {
            msg.endpoints[i].family = AF_INET6;
            memcpy(msg.endpoints[i].ip, p + i * 18, 16);
            netaddr_unmap(&msg.endpoints[i]);
            msg.endpoints[i].port = be16(p + i * 18 + 16);
        }
    }
    int len = disco_marshal(out, sizeof(out), &msg);
    if (len < 0) {
        probe_err(len == DISCO_ERR_LIMIT ? "limit" : "invalid");
        return;
    }
    /* Go marshals empty relay lists, but they cannot round-trip through Parse. */
    if (!msg.nendpoints &&
        (msg.type == DISCO_CALL_ME_MAYBE_VIA ||
         msg.type == DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE)) {
        probe_hex(out, (size_t)len);
        return;
    }
    /* Exercise framing and authentication for messages that can round-trip. */
    struct disco_envelope envelope;
    const uint8_t *shared = probe_fixed(r, "shared", 32);
    const uint8_t *boxed = probe_field(r, "packet", &n);
    if (!shared || !boxed || disco_envelope_parse(&envelope, boxed, n) ||
        disco_open_envelope(&msg, &envelope, KEY_AT(struct disco_shared, shared))) {
        probe_err("Go wrapper");
        return;
    }
    const struct disco_shared *key = KEY_AT(struct disco_shared, shared);
    int canonical = disco_marshal(packet, sizeof(packet), &msg);
    if (canonical != len || memcmp(packet, out, (size_t)len)) {
        probe_err("Go fields");
        return;
    }
    struct disco_envelope sealed;
    int plen = disco_seal(packet, sizeof(packet), &envelope.sender, key, &msg);
    if (plen < 0 || disco_envelope_parse(&sealed, packet, (size_t)plen) ||
        !key_disco_equal(&sealed.sender, &envelope.sender)) {
        probe_err("wrapper");
        return;
    }
    packet[plen - 1] ^= 1;
    if (!disco_open(&msg, packet, (size_t)plen, key)) {
        probe_err("authentication");
        return;
    }
    packet[plen - 1] ^= 1;
    if (disco_open(&msg, packet, (size_t)plen, key) ||
        disco_marshal(packet, sizeof(packet), &msg) != len || memcmp(packet, out, (size_t)len)) {
        probe_err("roundtrip");
        return;
    }
    probe_hex(out, (size_t)len);
}

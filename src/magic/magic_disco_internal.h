/* Disco (magic_disco.c, magic_disco_tx.c): pings, pongs and CallMeMaybe between paths, and
 * the peer relay client (magic_relay*.c) that offers relayed candidates. */
#ifndef SUBSCALE_MAGIC_DISCO_INTERNAL_H
#define SUBSCALE_MAGIC_DISCO_INTERNAL_H
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>

struct nm_node;
/* disco_key_fn for streamed pings, and their delivery once authenticated. */
const struct disco_shared *magic_disco_shared(void *ctx, const struct disco_public *sender);
void magic_streamed_disco(const struct magic_src *src, const struct disco_public *sender,
                          struct disco_msg *m);
/* Fresh endpoints went up: send the CallMeMaybe each path held back for them. */
void magic_endpoints_refreshed(void);
/* magic_disco.c. A disco ping's purpose and, for CLI pings, its size and reply. */
struct magic_ping_req {
    uint8_t purpose;
    int size; /* total disco ping bytes; 0 for the minimal ping */
    magic_ping_reply *reply;
    void *ctx;
};
/* A Ping from our node key, unpadded; and the Pong answering txid, seen from src. */
void magic_disco_ping_msg(struct disco_msg *m, const uint8_t txid[DISCO_TXID_SIZE]);
void magic_disco_pong_msg(struct disco_msg *m, const uint8_t txid[DISCO_TXID_SIZE],
                          const struct netaddr *src);
/* startDiscoPingLocked: retain the transaction until pong, timeout or cancellation. */
void magic_start_ping(struct path *p, const struct magic_addr *to, uint64_t now,
                      const struct magic_ping_req *req);
/* sendDiscoPingsLocked: ping every live candidate not pinged recently. */
void magic_send_pings(struct path *p, uint64_t now, int call_me_maybe);
/* The reference's line for to becoming p's best address, carrying the wire MTU it vouches
 * for and the txid of the pong that found it; a relay path's line (txid NULL) has none. */
void magic_log_best(const struct path *p, const struct magic_addr *to, uint32_t mtu,
                    const uint8_t *txid);
/* Handle a disco packet; returns 0 when pkt is not disco. */
#ifndef UTS_OMIT_CAPTURE
disco_plain_fn *magic_disco_capture(void);
#else
static inline disco_plain_fn *magic_disco_capture(void)
{
    return NULL;
}
#endif
int magic_disco_input(const struct magic_src *src, const uint8_t *pkt, size_t n);
/* magic_disco_tx.c: seal m with shared and send it to `to`: over DERP to derp_node
 * when to is a DERP address, else UDP behind Geneve when to.vni is set. Relay
 * handshake messages (Bind, Answer) set the Geneve control bit. */
int magic_disco_send(const struct disco_shared *shared, const struct magic_addr *to,
                     const struct node_public *derp_node, const struct disco_msg *m);

/* The peer relay client (magic_relay*.c, relaymanager.go): finds relay servers in the
 * netmap, allocates endpoints on them, handshakes and probes the relayed path, and
 * offers it to the path as a candidate below direct paths. These are its only entry
 * points; the reference compiles the same set out with ts_omit_nattraversal. */
/* After each netmap: the candidate servers and whether we may be a client. */
void magic_relay_config(void);
/* After a delta that moved n's home DERP: where its server, if it is one, is reached. */
void magic_relay_peer(const struct nm_node *n);
/* wantUDPRelayPathDiscoveryLocked, then discoverUDPRelayPathsLocked. */
void magic_relay_discover(struct path *p, uint64_t now);
/* stopWork: the path's peer left, changed disco key, or its slot is reused. */
void magic_relay_stop(const struct path *p);
/* Check whether a DERP peer may request a relay path before verifying its disco key. */
int magic_relay_cmm_allowed(const struct path *p);
void magic_disco_cmm(const struct magic_src *src, const struct path *p, struct disco_msg *m,
                     uint64_t now);
void magic_disco_alloc(const struct magic_src *src, const struct path *p, struct disco_msg *m,
                       struct disco_msg *out, uint64_t now);
/* A disco message for the client: over DERP a CallMeMaybeVia or an allocation
 * response, which it consumes (magic_relay_endpoint); over a relay (src->vni) a Ping, or
 * a Pong no path's ping claimed. The DERP handler has already verified eligibility
 * and the disco key for CallMeMaybeVia. */
void magic_relay_disco(struct path *p, const struct magic_src *src, struct disco_msg *m,
                       uint64_t now);
/* A Geneve control packet, which only relay servers send (BindChallenge); n excludes
 * the Geneve header. */
void magic_relay_control(const struct magic_src *src, const uint8_t *pkt, size_t n);
/* Retries and deadlines; returns the next one, or UINT64_MAX. */
uint64_t magic_relay_tick(uint64_t now);

#endif

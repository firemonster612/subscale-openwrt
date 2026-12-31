/* magicsock.c's calls and the timings the magic/ files share. Each file keeps its own state:
 * magicsock.c the configuration the others read here (netmap, node keys, whether the network
 * is up). The other jobs have their own headers: the path table magic_path.h, DERP
 * magic_derp_internal.h, the network measurements magic_net_internal.h, disco and the peer
 * relay client magic_disco_internal.h. */
#ifndef SUBSCALE_MAGIC_INTERNAL_H
#define SUBSCALE_MAGIC_INTERNAL_H
#include "base/key.h"
#include "base/netaddr.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>

#ifdef UTS_OMIT_UDPTRANSPORT
enum {
    MAGIC_UDP_ENABLED = 0
};
#else
enum {
    MAGIC_UDP_ENABLED = 1
};
#endif

/* magicsock.go and tsconst timings. */
enum {
    MAGIC_SESSION_ACTIVE_TIMEOUT_MS = 45000,      /* sessionActiveTimeout */
    MAGIC_UPGRADE_UDP_DIRECT_INTERVAL_MS = 60000, /* upgradeUDPDirectInterval */
    MAGIC_HEARTBEAT_INTERVAL_MS = 3000,           /* heartbeatInterval */
    MAGIC_TRUST_UDP_ADDR_DURATION_MS = 6500,      /* trustUDPAddrDuration */
    MAGIC_GOOD_ENOUGH_LATENCY_US = 5000,          /* goodEnoughLatency */
    MAGIC_ENDPOINTS_FRESH_ENOUGH_MS = 27000,      /* endpointsFreshEnoughDuration */
    MAGIC_PING_TIMEOUT_MS = 5000,                 /* pingTimeoutDuration */
    MAGIC_DISCO_PING_INTERVAL_MS = 5000,          /* discoPingInterval */
    /* capVerIsRelayCapable: peers from this capability version speak peer relay. */
    MAGIC_RELAY_CAPVER = 121,
};

/* 127.3.3.40:<region>, which stands for a DERP region as a peer address. */
struct netaddr magic_derp_addr(uint16_t region);

/* magic_udp.c. A lent send never outlives the TUN callback. join ends one before anything
 * else is queued or sent; assert_no_send aborts where none can be outstanding, or with the
 * pipeline, which may leave one, joins it. assert_idle comes before a socket closes, one of the
 * four places the pipeline drains (wg_lease.h): it drains, aborts if the pipeline still holds a
 * socket, and asserts no send. */
#if WG_CRYPTO_WORKERS
/* Fill target's socket for its address's family, or 0 while sends wait in the queue. */
int magic_udp_pipe_target(struct magic_pipe_target *target);
void magic_join_bulk(void);
void magic_assert_no_send(void);
void magic_assert_idle(void);
#else
static inline void magic_join_bulk(void)
{
}
static inline void magic_assert_no_send(void)
{
}
static inline void magic_assert_idle(void)
{
}
#endif
/* The family's socket for a send by the loop, after the pipeline sent what it queued: the
 * loop's datagrams follow the pipeline's on the wire. */

/* magicsock.c. input handles disco and passes the rest to WireGuard. */
int magic_train(const struct magic_src *src, uint8_t *pkt, size_t n, size_t stride);
void magic_input(const struct magic_src *src, const uint8_t *p, size_t n);
int magic_udp_send(const struct netaddr *to, const uint8_t *p, size_t n);
/* Sends p to to.ap, behind a Geneve header carrying protocol and control when to.vni
 * is set (a peer relay path). Never DERP. */
int magic_addr_send(const struct magic_addr *to, uint16_t protocol, int control, const uint8_t *p,
                    size_t n);
int magic_addr_equal(const struct magic_addr *a, const struct magic_addr *b);
/* Whether a finished netcheck round schedules the next: a node key, peers and a
 * WireGuard send within the session activity timeout. */
int magic_want_periodic_restun(void);
/* Whether the last netlink change left an interface up; true from magic_init. */
int magic_network_up(void);
struct netmap;
/* The netmap magic_set_config last took (magic_check_start's for the standalone
 * netcheck), or NULL. */
const struct netmap *magic_netmap(void);
/* Our node keys, as magic_set_config last gave them. A withdrawn key wipes priv and
 * clears have_key; pub keeps the last key. */
struct magic_identity {
    struct node_private priv;
    struct node_public pub;
    uint8_t have_key;
};
const struct magic_identity *magic_identity(void);

struct path;
/* magicsock.c: count a UDP WireGuard send, or act on its errno (noteBadEndpoint). */
void magic_udp_sent(struct path *p, const struct magic_addr *to, size_t n, int error);
/* magicsock.c: n bytes of WireGuard messages to peer went out, for magic_cb's sent. */
void magic_wireguard_sent(const struct node_public *peer, size_t n);
/* A disco ping's size plus IP, UDP and any Geneve headers. */
uint32_t magic_ping_wire_len(uint32_t size, const struct magic_addr *to);

#endif

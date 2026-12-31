/* The path table (magic_endpoint.c): each peer's path, its candidates and pings, and the
 * calls that read and change them, with the heartbeat (magic_heartbeat.c), WireGuard-only
 * selection (magic_wgonly.c) and each path's disco keys (magic_disco_key.c). */
#ifndef SUBSCALE_MAGIC_PATH_H
#define SUBSCALE_MAGIC_PATH_H
#include "base/key.h"
#include "base/netaddr.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include "wg/wg.h"
#include <stdbool.h>
#include <stdint.h>

/* Paths share WireGuard's session pool size: a peer worth a session is
 * worth a path. Candidate and ping slots are deliberate caps where Go grows. The
 * largest round of pings (discoPing, heartbeat) goes to every candidate and one more
 * path, DERP or best, so a round never evicts a ping it started. */
enum {
    MAGIC_PATHS = WG_MAX_SESSIONS,
    PATH_EPS = 8,
    PATH_PINGS = PATH_EPS + 1
};
enum {
    MAGIC_PING_DISCOVERY,
    MAGIC_PING_HEARTBEAT,
    MAGIC_PING_CLI,
    MAGIC_PING_WIREGUARD,
    MAGIC_PING_ROUTECHECK
};

/* endpointState: one candidate ip:port of a peer. Times are ms, zero never. */
struct ep {
    struct netaddr addr; /* family 0: free slot */
    uint64_t last_ping, last_got_ping, call_me_maybe;
    /* The field for the path's mode (path.wireguard_only); a rebind clears both. */
    union {
        uint8_t rx_txid[DISCO_TXID_SIZE]; /* a disco peer's last ping, to drop duplicates */
        uint32_t latency_us; /* a WireGuard-only peer's latest ICMP RTT, zero unknown */
    } by_mode;
    int8_t index;      /* position in the netmap's Endpoints, -1 when absent */
    uint8_t cmm : 1;   /* named by the last CallMeMaybe */
    uint8_t heard : 1; /* received a direct ping or pong */
};
typedef void magic_ping_reply(void *ctx, const struct magic_addr *via, uint64_t latency_us);
struct ping {
    uint64_t at_us;
    magic_ping_reply *reply;
    void *ctx;
    uint8_t txid[DISCO_TXID_SIZE];
    struct magic_addr to;
    uint16_t size; /* the size asked for, as the reference's sp.size: 0 for an unpadded ping */
    uint8_t purpose;
    uint8_t used; /* bit 0 for a single ping, bits 1 to 6 for pending MTU probe sizes */
};
_Static_assert(DISCO_MAX_PACKET <= UINT16_MAX, "struct ping's size holds any disco packet");
/* addrQuality: a path with the latency and wire MTU its pong measured. */
struct magic_quality {
    struct magic_addr addr;
    uint32_t latency_us, mtu;
};
/* endpoint.go's per-peer state, kept only for peers we exchange packets with. disco is
 * the active disco key (endpointDisco.key) and shared its secret; alt is the other one:
 * control's while the TSMP-advertised key is active (tsmp_active), else the advertised
 * one, zero for none. */
struct path {
    struct node_public node;
    struct disco_public disco, alt;
    struct disco_shared shared;
    struct ep eps[PATH_EPS];
    struct ping pings[PATH_PINGS];
    struct magic_quality best;      /* bestAddr; addr.ap.family 0: none */
    struct disco_public best_relay; /* bestAddr.relayServerDisco; zero unless best.addr.vni */
    uint64_t trust_until, last_full_ping, last_send_ext, heartbeat_at, last_used;
    uint64_t last_relay_discovery; /* lastUDPRelayPathDiscovery, ms; zero never */
    uint16_t home_derp, derp_route;
    uint8_t used, expired, has_disco;
    /* relay_skipped: the last relay discovery round was skipped for a handshake. */
    uint8_t want_cmm : 1, wireguard_only : 1, relay_capable : 1, relay_skipped : 1, tsmp_active : 1;
};
/* magic_heartbeat.c. Arms the path timer for when unless it already fires sooner;
 * disarm stops it. */
void magic_arm(uint64_t when);
void magic_disarm(void);
/* noteTxActivityExtTriggerLocked: a WireGuard send or CLI ping keeps the session
 * active and its heartbeat running. */
void magic_note_send(struct path *p, uint64_t now);

/* magic_endpoint.c, the path table's owner. */
/* The peer's path, taking a slot for a netmap peer without one: a free slot, else
 * the least recently used path unless its peer was active within WG_SESSION_BUSY.
 * NULL for peers not in the netmap, or while every path is busy (logged). */
struct path *magic_path_get(const struct node_public *node);
#ifndef UTS_OMIT_ROUTECHECK
/* A routecheck probe can reuse an idle path but does not keep a slot busy. */
struct path *magic_path_probe(const struct node_public *node);
#else
static inline struct path *magic_path_probe(const struct node_public *node)
{
    (void)node;
    return NULL;
}
#endif
/* The path was used at now: the least recently used path is the one a new peer takes. */
static inline void magic_path_touch(struct path *p, uint64_t now)
{
    p->last_used = now;
}
/* The peer's path, or NULL; never takes a slot. */
struct path *magic_path_find(const struct node_public *node);
/* The paths in use in slot order, one per call: pass NULL for the first, then the last. */
struct path *magic_path_next(const struct path *after);
/* Each index links only active slots, with as many links as active paths. */
bool magic_path_indexes_valid(void);
/* Paths with this disco key, one per call: pass NULL for the first, then the last. */
struct path *magic_path_next_disco(const struct disco_public *disco, const struct path *after);
struct nm_node;
/* The netmap peer with this node key, or NULL. */
const struct nm_node *magic_netmap_peer(const struct node_public *key);
/* A path with disco as its active key, else as its other key; never takes a slot. */
struct path *magic_path_for_disco(const struct disco_public *disco);
/* Make key p's active disco key: indexed, with its shared secret. */
void magic_path_set_disco(struct path *p, const struct disco_public *key);
void magic_path_clear_best(struct path *p);
/* noteBadEndpoint: best's address is gone, so forget it and when its candidate was last
 * pinged; a disco peer's CallMeMaybe for it, a WireGuard-only peer's latency. */
void magic_path_bad_endpoint(struct path *p);
/* After a rebind: no best path and no candidate's ping history, so discovery starts over. */
void magic_path_rebound(struct path *p);
struct ep *magic_ep_find(struct path *p, const struct netaddr *a);
/* A slot holding a copy of want: a free or stale one, else at the cap the non-best
 * candidate ranked lowest by last received ping, then netmap order. NULL when want
 * ranks no higher than that one. */
struct ep *magic_ep_add(struct path *p, const struct ep *want, uint64_t now);
enum magic_delete_reason {
    MAGIC_DELETE_CONTROL,
    MAGIC_DELETE_SEND,
    MAGIC_DELETE_CANDIDATE,
    MAGIC_DELETE_CMM
};
void magic_ep_delete(struct path *p, struct ep *e, enum magic_delete_reason reason);
/* endpointState.shouldDeleteLocked */
bool magic_ep_stale(const struct ep *e, uint64_t now);
/* betterAddr: the same path is better with a larger MTU; otherwise a direct path beats a
 * relayed one, then a beats b by enough latency percentage plus address points. */
bool magic_better_addr(const struct magic_quality *a, const struct magic_quality *b);
/* Whether best is a trusted direct path, which makes relay discovery pointless. */
bool magic_best_direct(const struct path *p, uint64_t now);
/* addrForWireGuardSendLocked for a WireGuard-only peer. */
void magic_wireguard_addr(struct path *p, uint64_t now);
/* Wipe every path and stop the timer, for a new identity. */
void magic_paths_clear(void);
/* Re-read each path's peer from the netmap, dropping peers that left. */
void magic_paths_refresh(uint64_t now);
void magic_icmp_close(void);

/* magic_disco_key.c: our disco key, and a peer's two, endpoint.go's endpointDisco.
 * new_key replaces ours, as RotateDiscoKey replaces discoInfo: paths and peers' keys stay,
 * the secrets shared under our old key go. shared_key is the box key between ours and peer,
 * derived anew, for relay servers' keys; secret is the same for a netmap peer's or path's
 * key, derived once per key and kept (discoInfo). Both return -1 for a low-order peer key. */
void magic_disco_new_key(void);
int magic_disco_shared_key(struct disco_shared *out, const struct disco_public *peer);
int magic_disco_secret(struct disco_shared *out, const struct disco_public *peer);
/* The key control last sent for p. */
const struct disco_public *magic_disco_control_key(const struct path *p);
/* updateDiscoKey: control now sends key for p, a change from magic_disco_control_key. */
void magic_disco_control(struct path *p, const struct disco_public *key);
/* Whether key is either of p's disco keys. */
int magic_path_has_disco(const struct path *p, const struct disco_public *key);
/* Who sent a disco message, found before its box opens and taking no path slot: p, or
 * fresh, a netmap peer with the sender's key that has no path yet. */
struct magic_disco_from {
    const struct disco_public *sender;
    struct path *p;
    const struct node_public *fresh;
};
/* Over DERP, the sending node when either key of its path matches, or with no path, the key
 * control sent it; otherwise a path with that key, else the first netmap peer with it. */
struct magic_disco_from magic_disco_from(const struct magic_src *src,
                                         const struct disco_public *sender);
/* The secret that opens a message from f's sender, or NULL. A key other than p's active one
 * is copied into scratch, which the result then points at. */
const struct disco_shared *magic_disco_from_secret(const struct magic_disco_from *f,
                                                   struct disco_shared *scratch);
/* Once the box opened: the sender's path, taking a slot for fresh; NULL while all are busy. */
struct path *magic_disco_from_path(const struct magic_disco_from *f);
/* checkAndUpdateDiscoKey: a message from p's other key makes it the active one. */
void magic_disco_seen(struct path *p, const struct disco_public *sender);

/* The DERP region a peer last reached us on. learn records it, taking a path for a
 * netmap peer without one; forget clears it when it is still region (PeerGone); drop
 * clears every route through region, whose connection closed. */
void magic_derp_route_learn(const struct node_public *node, uint16_t region);
void magic_derp_route_forget(const struct node_public *node, uint16_t region);
void magic_derp_routes_drop(uint16_t region);

#endif

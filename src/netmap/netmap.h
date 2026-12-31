/* Transactional streaming MapResponses in two caller-owned, compacting arenas. */
#ifndef SUBSCALE_NETMAP_H
#define SUBSCALE_NETMAP_H
#include "base/gotime.h"
#include "base/key.h"
#include "base/netaddr.h"

#include "netmap/netmap_peers.h"   // IWYU pragma: export
#include "netmap/netmap_records.h" // IWYU pragma: export
/* The daemon's netmap storage per peer: a typical peer costs about 1 KiB across both banks
 * (see netmap_init), plus its Hostinfo, StableID and user. */
#define NETMAP_PEER_BYTES 1310u
#define NETMAP_STORE_BYTES (NETMAP_MAX_PEERS * NETMAP_PEER_BYTES)
enum {
    NETMAP_JSON_BYTES_MAX = 1u << 30
};
/* A peer filter, as tailnet lock's signature check. After each published response, and on
 * netmap_refilter, it sees m with every peer and sets bit i of drop (zeroed) to hide the
 * peer at position i of the peer list, for i below NETMAP_FILTER_MAX. It returns 1 to hide
 * every peer past that too, else 0. Hidden peers leave the peer list until a later decision
 * keeps them; responses still update them. */
enum {
    NETMAP_FILTER_MAX = (NETMAP_MAX_PEERS + 7) & ~7
};
/* What the published map changed since netmap_take_changes last ran, in the classes of
 * controlclient's NodeMutationsFromPatch: PRESENCE for peers' Online and LastSeen, PATHS for
 * their Endpoints and HomeDERP (the peers in ids). ALL is every other change, including
 * more PATHS peers than ids holds, a refilter and a new session; a consumer that does its
 * full work for ALL, or for nothing classified, stays correct. */
enum {
    NETMAP_CHANGED_PRESENCE = 1,
    NETMAP_CHANGED_PATHS = 2,
    NETMAP_CHANGED_ALL = 4,
};
enum {
    NETMAP_CHANGED_IDS = 8
};
struct netmap_changes {
    uint8_t what, count;
    int64_t ids[NETMAP_CHANGED_IDS];
};
/* Whether c is a delta that only PRESENCE and PATHS describe. */
static inline int netmap_changes_narrow(const struct netmap_changes *c)
{
    return c->what && !(c->what & NETMAP_CHANGED_ALL);
}
struct netmap;
typedef int netmap_filter_fn(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8]);
/* A published map and what src/netmap needs to update it. Only src/netmap reads these fields
 * (tools/checks/structure.py, netmap-internal); everyone else uses the accessors below. The
 * response being parsed is not here but in netmap.c's struct netmap_parse, apart from its
 * first error. */
struct netmap {
    uint8_t *bank[2];         /* the two arenas: one published, one staging the next response */
    uint32_t bank_size;       /* bytes in each bank */
    uint32_t bank_used[2];    /* bytes allocated in each bank, from 8: offset 0 means none */
    uint8_t published;        /* the index of the published bank; the other one stages */
    struct nm_state state[2]; /* each bank's map: its self node, peers, DNS, DERP and more */
    /* Per bank, beside state: the session's last TKAInfo, and the peers the filter hid,
     * which responses still update. */
    nm_off tka_info[2];
    struct nm_node_list hidden_peers[2];
    uint32_t compacted_used; /* the published bank's use after its last compacting copy */
    /* Differs from every earlier value once a commit moves the published records or the
     * netmap is initialised, so a reader that keeps offsets across loop turns sees them go.
     * An in-place apply leaves every earlier record where it was and keeps it. */
    uint32_t commit;
    /* The local time the current response arrived (netmap_set_time); the last nonzero
     * ControlTime and the local time it arrived, for netmap_control_now. */
    struct gotime received, control_time, control_observed;
    uint8_t new_session;     /* netmap_reset: the next published response replaces the map */
    uint8_t limit_exceeded;  /* the netmap_limit the last response hit, until the next begins */
    uint8_t filter_overflow; /* latched deny-all until a complete packet filter replacement */
    uint8_t ssh_overflow;    /* latched deny-all SSH policy until a valid SSHPolicy */
    uint8_t policy_invalid, policy_unlocked; /* netmap_policy.c, for the published map */
    uint8_t source_indexed; /* netmap_source.c's address index covers the published map */
    int8_t error; /* the first NETMAP_* error of the response being parsed, which ends it */
    /* The last end's PingRequest, at this offset in bank ping_bank; 0 when it had none. */
    nm_off ping;
    uint8_t ping_bank;
#ifndef UTS_OMIT_LOGTAIL
    uint8_t disable_logtail; /* the last response committed and requested it */
#endif
#ifndef UTS_OMIT_CACHENETMAP
    uint8_t replaying;  /* netmap_set_replaying: responses come from the cache */
    uint8_t from_cache; /* the published map was replayed from the cache */
#endif
    netmap_filter_fn *peer_filter; /* netmap_set_filter: hides peers tailnet lock rejects */
    struct netmap_changes changes; /* what netmap_take_changes returns next */
};
enum {
    NETMAP_OK = 0,
    NETMAP_INVALID = -1,
    NETMAP_OVERFLOW = -2,
    NETMAP_NO_NODE = -3,
    NETMAP_TOO_MANY_PEERS = -4,
    NETMAP_BUSY = -5 /* another netmap's response is mid-parse */
};
/* The normal JSON token limit. A c2n debug netmap request may be larger: allow
 * a quarter of both banks so its base64 still fits in a staging bank. */
enum {
    NETMAP_C2N_REQUEST_MAX = NETMAP_STORE_BYTES / 4
};
enum {
    NETMAP_TOKEN_MAX = 12 * 1024
};
/* The most JSON one node's retained members may take while parsing. Overflow
 * rejects the whole MapResponse, so this holds a peer's Hostinfo with about
 * 1000 routes (unit_netmap_json: large_hostinfo). */
enum {
    NETMAP_METADATA_MAX = 64 * 1024
};
/* mem may be unaligned. It is split into two 8-byte-aligned banks. No heap
 * or whole-response buffer. Tokens kept as strings are limited to
 * NETMAP_TOKEN_MAX decoded bytes; larger unknown fields are still skipped in constant space.
 * A response parses into the staging bank. end then applies it in one of two ways:
 * - Usually it copies the reachable published map into the staging bank after the
 *   response, reclaiming all garbage, applies the response there and swaps banks. The
 *   staging bank must fit the live map plus the response.
 * - A response that only changes, adds or removes single peers and user profiles (no full
 *   Peers list, Node, DNS, DERP, Domain, packet filter, SSH policy, PingRequest, TKAInfo
 *   or KeySignature, and not a session's first) is copied into the published bank and
 *   applied there, when it fits beside the map and the bank has grown less than a 32nd
 *   since its last compacting copy. That apply neither allocates nor fails; what it
 *   replaces stays in the bank until the next compacting copy.
 * Either way a failed response leaves all published offsets and bytes unchanged, but a
 * filter overflow latches deny-all policy until a valid PacketFilter replacement commits.
 * Accessors borrow the active bank until the next successful end. Peak is memlen + sizeof(netmap),
 * plus NETMAP_METADATA_MAX of scratch that all netmaps share (one parses at a time) and bounded
 * call stack. A routing-only peer costs 512 bytes per bank: 240 for
 * nm_node, four 24-byte prefixes, four 32-byte endpoints, and 48 for a 40-byte
 * name plus terminator/alignment. Both banks reserve 1024 bytes per such peer;
 * StableID, Hostinfo, tags, zones and other strings cost extra, rounded to 8.
 * The caller's block sets the byte capacity; NETMAP_MAX_PEERS caps the peer count. */
void netmap_init(struct netmap *m, void *mem, size_t memlen);
/* Release whole idle pages of an anonymous arena after a response. Skips a bank
 * that still holds a response in progress or a readable PingRequest. */
void netmap_discard_inactive(const struct netmap *m);
#ifndef UTS_OMIT_CACHENETMAP
/* netmap_init again on the same memory, keeping the peer filter. */
void netmap_clear(struct netmap *m);
#endif
/* Feed one JSON MapResponse in arbitrary chunks; 0 or a NETMAP_* error. Finish
 * it with end, or drop it with abort; both reset the transaction. end returns
 * 1 when it published the response, 0 for KeepAlive, or a NETMAP_* error.
 * One response parses at a time across all netmaps: from a map's first feed until its end,
 * abort or netmap_init, feed and end on any other map fail with NETMAP_BUSY and change
 * nothing. */
int netmap_feed(struct netmap *m, const uint8_t *json, size_t n);
int netmap_end(struct netmap *m);
void netmap_abort(struct netmap *m);
#ifndef UTS_OMIT_DEBUG
uint32_t netmap_commit_id(const struct netmap *m);
#endif
/* The PingRequest of the response netmap_end just finished, KeepAlive included,
 * with every string NUL-terminated. Returns 0 when it had none. Valid until the
 * next feed. */
struct netmap_ping {
    const char *url, *types, *ip, *payload;
    size_t payload_len;
    int url_is_noise, log;
};
int netmap_ping(const struct netmap *m, struct netmap_ping *out);
#ifndef UTS_OMIT_LOGTAIL
int netmap_disable_logtail(const struct netmap *m);
#else
static inline int netmap_disable_logtail(const struct netmap *m)
{
    (void)m;
    return 0;
}
#endif
/* Start a new session, as Go's fresh mapSession: the next published response
 * replaces the map instead of updating it, and fails with NETMAP_NO_NODE if it
 * lacks Node. Until then the current map stays published. */
void netmap_reset(struct netmap *m);
/* Returns what the published map changed since the last call, and starts over. */
struct netmap_changes netmap_take_changes(struct netmap *m);
/* Set the observation time used by PeerSeenChange=true, in Unix seconds.
 * The sans-IO caller must supply it before processing seen=true updates. */
void netmap_set_time(struct netmap *m, int64_t seconds, uint32_t nanoseconds);
#ifndef UTS_OMIT_CACHENETMAP
/* Ignore ControlTime and mark publications as cached during replay. */
void netmap_set_replaying(struct netmap *m, int replaying);
#endif
#ifndef UTS_OMIT_TAILNETLOCK
void netmap_set_filter(struct netmap *m, netmap_filter_fn *f);
void netmap_refilter(struct netmap *m);
/* The first peer the filter hides, sorted by ID like the peer list; follow ->next. */
const struct nm_node *netmap_hidden_peers(const struct netmap *m);
#else
static inline void netmap_set_filter(struct netmap *m, netmap_filter_fn *f)
{
    (void)m;
    (void)f;
}
static inline void netmap_refilter(struct netmap *m)
{
    (void)m;
}
#endif
/* netmap.TKAEnabled from the session's last MapResponse.TKAInfo, with TKAHead into head
 * (zero when absent or invalid). */
int netmap_tka(const struct netmap *m, struct tka_hash *head);
/* Apply the most recent authenticated ControlTime offset to a local Go time.
 * Until a time arrives, return local unchanged. */
struct gotime netmap_control_now(const struct netmap *m, struct gotime local);
const struct nm_state *netmap_state(const struct netmap *m);
/* netmap_<kind>_at, one per record kind: the published record r names, or NULL when it names
 * none. netmap.c defines them; call them through netmap_at. */
#define NETMAP_RECORD_AT(kind) \
    const struct nm_##kind *netmap_##kind##_at(const struct netmap *m, struct nm_##kind##_ref r);
NETMAP_RECORD_KINDS(NETMAP_RECORD_AT)
#undef NETMAP_RECORD_AT
/* The published record ref names, of the kind ref's type names: netmap_at(m, n->hostinfo) is
 * a const struct nm_hostinfo *. NULL when ref names none. */
#define netmap_at(m, ref) \
    _Generic((ref), \
        struct nm_text_ref: netmap_text_at, \
        struct nm_prefix_ref: netmap_prefix_at, \
        struct nm_endpoint_ref: netmap_endpoint_at, \
        struct nm_hostinfo_ref: netmap_hostinfo_at, \
        struct nm_node_ref: netmap_node_at, \
        struct nm_user_ref: netmap_user_at, \
        struct nm_resolver_ref: netmap_resolver_at, \
        struct nm_route_ref: netmap_route_at, \
        struct nm_record_ref: netmap_record_at, \
        struct nm_dns_ref: netmap_dns_at, \
        struct nm_derp_node_ref: netmap_derp_node_at, \
        struct nm_region_ref: netmap_region_at, \
        struct nm_derp_ref: netmap_derp_at, \
        struct nm_filter_addr_ref: netmap_filter_addr_at, \
        struct nm_filter_rule_ref: netmap_filter_rule_at, \
        struct nm_filter_group_ref: netmap_filter_group_at)((m), (ref))
/* A list's first record, and the record after e, each of the list's own kind, or NULL at its
 * end: for (const struct nm_node *n = netmap_first(m, list); n; n = netmap_next(m, n)). */
#define netmap_first(m, list) netmap_at((m), (list).first)
#define netmap_next(m, e) netmap_at((m), (e)->next)
/* The published map's self node, or NULL before one arrives. */
static inline const struct nm_node *netmap_self(const struct netmap *m)
{
    return netmap_at(m, netmap_state(m)->self);
}
#ifndef UTS_OMIT_CACHENETMAP
static inline int netmap_is_cached(const struct netmap *m)
{
    return m && m->from_cache;
}
/* The last local home relay is stored on the cached self node. */
static inline uint16_t netmap_cached_home(const struct netmap *m)
{
    if (!netmap_is_cached(m))
        return 0;
    const struct nm_node *self = netmap_self(m);
    return self ? netmap_u16(self->home_derp) : 0;
}
#else
static inline int netmap_is_cached(const struct netmap *m)
{
    (void)m;
    return 0;
}
static inline uint16_t netmap_cached_home(const struct netmap *m)
{
    (void)m;
    return 0;
}
#endif
const char *netmap_string(const struct netmap *m, struct nm_str s);
/* The first and next visible peers in the published map. */
static inline const struct nm_node *netmap_first_peer(const struct netmap *m)
{
    return netmap_first(m, netmap_state(m)->peers);
}
static inline const struct nm_node *netmap_next_peer(const struct netmap *m,
                                                     const struct nm_node *peer)
{
    return netmap_next(m, peer);
}
static inline int netmap_peer_online(const struct nm_node *peer)
{
    return peer->online == NETMAP_ONLINE;
}
static inline const char *netmap_domain(const struct netmap *m)
{
    return netmap_string(m, netmap_state(m)->domain);
}
/* Whether node's CapMap holds cap, with or without values; false for a NULL node. */
int netmap_node_has_cap(const struct netmap *m, const struct nm_node *node, const char *cap);
/* The JSON value node's CapMap holds for cap (an array of values, or null), with its length in
 * *len; NULL for a NULL node or one without cap. */
const char *netmap_node_cap(const struct netmap *m, const struct nm_node *node, const char *cap,
                            size_t *len);
/* The published user profile with this ID, or NULL; NULL for a NULL map. */
const struct nm_user *netmap_user(const struct netmap *m, int64_t id);
/* The published DERP map's first region in map order (follow ->next), or NULL. */
const struct nm_region *netmap_regions(const struct netmap *m);
/* The published DERP region with this RegionID, or NULL. */
const struct nm_region *netmap_region(const struct netmap *m, int64_t id);
/* netmap.MagicDNSSuffix: the self name after its first label, without the root
 * dot; empty for a NULL map or one without self. */
void netmap_magic_dns_suffix(const struct netmap *m, char *out, size_t cap);
/* Reference display name and its distinct sanitized hostname, if any. */
void netmap_display_names(const struct netmap *m, const struct nm_node *node, char name[static 256],
                          char host[static 64]);
/* Source-capability callback for filters, over an immutable published map; source
 * addresses are identified by the peer's assigned addresses. A peer marked
 * UnsignedPeerAPIOnly holds no capability. */
int netmap_source_has_cap(const struct netmap *map, const struct netaddr *src, const char *cap);
/* Who a source address is, as LocalBackend.WhoIs (NodeByAddr): the node, self included,
 * that owns this exact address, never the owner of a route it falls in, so a host behind
 * a subnet router or an exit node is no node. For routing, see engine_peer_for_ip.
 * tools/checks/structure.py (identity) keeps PeerAPI, SSH, serve and whois on this. */
const struct nm_node *netmap_source_node(const struct netmap *map, const struct netaddr *addr);
/* netcheck's nodeAddrPort: node n's STUN address for family, on STUNPort or 3478.
 * STUNTestIP wins, then the family's IPv4 or IPv6 field. Returns 0 with the literal
 * address in to; 1 when both are empty, with to's family and port set and the HostName
 * to resolve in *host (borrowed from m); -1 when STUN is off or the address is unusable. */
int netmap_stun_node(const struct netmap *m, const struct nm_derp_node *n, int family,
                     struct netaddr *to, const char **host);
/* The region's STUN target for one family: its first node with a usable literal
 * address. Returns 0, or -1 when it has none. */
int netmap_stun_target(const struct netmap *m, const struct nm_region *g, int family,
                       struct netaddr *to);
/* The peer's first advertised address and PeerAPI port for this family. */
int netmap_peerapi_family(const struct netmap *m, const struct nm_node *peer, int family,
                          struct netaddr *out);
/* PeerAPI endpoint advertised in Hostinfo.Services, preferring a shared IPv4
 * family, then IPv6. Returns 1, or 0 if either family has no usable endpoint. */
int netmap_peerapi(const struct netmap *m, const struct nm_node *peer, struct netaddr *out);
/* Storage for a read-only map that borrows another netmap's published bank. */
struct netmap_view {
    struct netmap map; /* read it only through netmap_view_without_peers' result */
};
/* Fills view with m's published map minus its peers, for readers that need only self, DNS,
 * routes and records, and returns it for the accessors above. It borrows m's active bank
 * until m's next successful end, and has no staging bank to feed. */
static inline const struct netmap *netmap_view_without_peers(struct netmap_view *view,
                                                             const struct netmap *m)
{
    struct netmap *v = &view->map;
    v->source_indexed = 0;
    v->published = 0;
    v->bank[0] = m->bank[m->published];
    v->state[0] = m->state[m->published];
    v->state[0].peers.first.off = 0;
    return v;
}
#endif

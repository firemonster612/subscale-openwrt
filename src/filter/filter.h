/* Stateful Tailscale ingress policy, borrowing compact rules from a committed netmap. */
#ifndef SUBSCALE_FILTER_H
#define SUBSCALE_FILTER_H
#include "netmap/netmap_policy.h"
#include "proto/packet.h"
struct netmap;

enum filter_verdict {
    FILTER_DROP,
    FILTER_DROP_SILENTLY,
    FILTER_ACCEPT,
    FILTER_NO_VERDICT
};
enum {
    FILTER_STATE_ENTRIES = 512,
    FILTER_HASH_BUCKETS = 1024 /* a power of two */
};
/* IPv4 tuples use IPv4-mapped IPv6 bytes, just like Go flowtrack.Tuple. newer, older and
 * hash_next hold one-based entry indices, 0 ending a list, so zeroed .bss is an empty cache. */
struct filter_flow {
    uint8_t src[16], dst[16];
    uint16_t sport, dport, newer, older, hash_next;
    uint8_t proto;
};
/* buckets, newest and oldest hold one-based entry indices, so zeroed .bss is an empty table. */
struct filter_cache {
    struct filter_flow entries[FILTER_STATE_ENTRIES];
    uint16_t buckets[FILTER_HASH_BUCKETS];
    uint16_t count, newest, oldest;
};
/* Normal and jailed filters have independent LRUs, including across map updates. */
struct filter_state {
    struct filter_cache normal, jailed;
};
/* What a filter borrows. map and local must outlive the filter; local is a flat
 * caller-owned array, not an arena list, and includes advertised subnet routes as well as
 * the node's own addresses. state carries flows across replacements. */
struct filter_config {
    const struct netmap *map;
    const struct netprefix *local;
    size_t nlocal;
    struct filter_state *state;
    /* Whether ip routes to a jailed peer: tstun's peer selection, by source inbound and
     * destination outbound. Required. */
    int (*peer_is_jailed)(const struct netmap *map, const struct netaddr *ip);
    /* Whether src holds cap in map. Optional; NULL makes cap: sources fail, like Go's nil
     * CapTestFunc. */
    int (*has_cap)(const struct netmap *map, const struct netaddr *src, const char *cap);
    /* ShieldsUp: no rule admits a packet, as in NewShieldsUpFilter. */
    int shields_up;
};
struct filter {
    struct filter_config config;
    uint8_t have_jailed;
};
/* Reset only metadata, and the hash buckets of a cache that held flows; unused entries remain
 * untouched and nonresident. state starts zeroed, as static storage does. */
void filter_state_init(struct filter_state *state);
/* ShieldsUp from now on, applying at once. Raising it discards the normal filter's flows
 * and keeps the jailed filter's: NewShieldsUpFilter starts without the normal filter's. */
void filter_set_shields_up(struct filter *f, int enabled);
/* Whether a shields-up filter judges packets from src: under ShieldsUp, or from a
 * jailed peer, whose filter is a shields-up one. */
int filter_shields_up(const struct filter *f, const struct netaddr *src);
/* Build after netmap_end publishes a map. No heap or packet copy. Rebuild after every
 * netmap change. Rejected PacketFilter overflows latch a live deny-all rule set in the
 * borrowed map, visible even to existing filters; outbound and established return traffic
 * retain Go's deny-all behavior. netmap_policy_rules_usable exposes the condition. */
void filter_init(struct filter *f, const struct filter_config *config);
/* q comes from packet_parse; an empty packet passes, an undecodable one drops.
 * State changes through the config's state. RunIn/RunOut currently return only DROP or
 * ACCEPT; the other enum values retain Go's numbering for callers that also
 * implement filter hooks. */
enum filter_verdict filter_check_in(const struct filter *f, const struct packet *q);
enum filter_verdict filter_check_out(const struct filter *f, const struct packet *q);
/* UpdateOutboundFlowState: record a UDP or SCTP packet's return flow without
 * checking it, for packets injected past the outbound filter. */
void filter_track_out(const struct filter *f, const struct packet *q);
#endif

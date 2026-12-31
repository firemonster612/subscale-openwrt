/* Private to src/netmap/ and test/netmap/: the MapResponse schema (netmap_schema.c), with its
 * clone and compare, shared by the parser (netmap_parse.c) and the arena (netmap.c), and
 * the staging-bank allocator they write through. */
#ifndef SUBSCALE_NETMAP_INTERNAL_H
#define SUBSCALE_NETMAP_INTERNAL_H
#include "netmap/netmap.h"
#include "netmap/netmap_metadata.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>

/* Any list head, as the schema code reads one in the arena by its field's offset: every
 * nm_*_list has this layout. */
struct nm_list {
    nm_off off;
    uint32_t nonnil;
};
struct nm_change_ref {
    nm_off off;
};
struct nm_change_list {
    struct nm_change_ref first;
    uint32_t nonnil;
};
/* A PeersRemoved, OnlineChange or PeerSeenChange entry: a node ID and its new value. */
struct nm_change {
    struct nm_change_ref next;
#ifndef UTS_OMIT_CACHENETMAP
    struct nm_node_ref removed_node;
#endif
    int64_t id;
    uint8_t value;
};
/* One decoded MapResponse, before it applies to the staged map. */
struct nm_response {
    struct gotime control_time;
    struct nm_node_ref self;
    struct nm_dns_ref dns;
    struct nm_derp_ref derp;
    struct nm_node_list peers, changed;
    struct nm_change_list removed;
    struct nm_node_list patches;
    struct nm_change_list seen, online;
    struct nm_user_list users;
    struct nm_filter_rule_list filter;
    struct nm_filter_group_list filters;
    struct nm_str domain;
    uint8_t keepalive, ssh_policy_set, ssh_policy_invalid;
    uint8_t filter_replaced; /* apply replaced every filter group, which clears the latch */
    struct nm_str client_version, ssh_policy;
    struct nm_str display_messages, domain_audit_log_id;
    struct nm_text_list health;
    uint8_t debug_collect_services;
#ifndef UTS_OMIT_LOGTAIL
    uint8_t disable_logtail;
#endif
    nm_off ping, tka;
};

#ifndef UTS_OMIT_LOGTAIL
static inline void netmap_note_debug(struct netmap *m, const struct nm_response *r, int committed)
{
    m->disable_logtail = committed && r->disable_logtail;
}
#else
static inline void netmap_note_debug(struct netmap *m, const struct nm_response *r, int committed)
{
    (void)m;
    (void)r;
    (void)committed;
}
#endif
/* tailcfg.TKAInfo. */
struct nm_tka {
    struct nm_str head;
    uint8_t disabled;
};
/* tailcfg.PingRequest. Oversized payloads leave the base64 text empty. */
struct nm_ping {
    struct nm_str url, types, ip, payload;
    uint8_t url_is_noise, log;
};

enum nm_type {
    NETMAP_T_I64,
    NETMAP_T_BOOL,
    NETMAP_T_OPTBOOL,
    NETMAP_T_STRING,
    NETMAP_T_NODEKEY,
    NETMAP_T_DISCOKEY,
    NETMAP_T_TIME,
    NETMAP_T_OBJECT,
    NETMAP_T_LIST,
    NETMAP_T_MAP,
    NETMAP_T_PREFIX,
    NETMAP_T_ENDPOINT,
    NETMAP_T_IP,
    NETMAP_T_DECIMAL,
    NETMAP_T_FILTERIP,
    NETMAP_T_PROTOS,
    NETMAP_T_OLDBITS,
    NETMAP_T_U16,
    NETMAP_T_BADBITS,
    NETMAP_T_EMBED,
    NETMAP_T_DNS_CAPS,
    NETMAP_T_RAW,
    NETMAP_T_SSH_POLICY,
    NETMAP_T_BLOB
};
enum nm_schema {
    NETMAP_S_SKIP,
    NETMAP_S_RESPONSE,
    NETMAP_S_NODE,
    NETMAP_S_HOST,
    NETMAP_S_USER,
    NETMAP_S_DNS,
    NETMAP_S_RESOLVER,
    NETMAP_S_ROUTE,
    NETMAP_S_RECORD,
    NETMAP_S_DERP,
    NETMAP_S_REGION,
    NETMAP_S_DERPNODE,
    NETMAP_S_CHANGE,
    NETMAP_S_TEXT,
    NETMAP_S_PREFIX_ITEM,
    NETMAP_S_ENDPOINT_ITEM,
    NETMAP_S_IP_ITEM,
    NETMAP_S_ID_ITEM,
    NETMAP_S_PATCH,
    NETMAP_S_FILTER_RULE,
    NETMAP_S_FILTER_SRC,
    NETMAP_S_FILTER_DST,
    NETMAP_S_FILTER_PORTS,
    NETMAP_S_FILTER_GROUP,
    NETMAP_S_FILTER_PROTO,
    NETMAP_S_FILTER_BITS,
    NETMAP_S_PING,
    NETMAP_S_TKA_INFO,
#ifndef UTS_OMIT_LOGTAIL
    NETMAP_S_DEBUG,
#endif
    NETMAP_S_COUNT
};
enum {
    NETMAP_KEY_SET = 1,
    NETMAP_DISCO_SET = 2,
    NETMAP_EXPIRY_SET = 4,
    NETMAP_SEEN_SET = 8,
    NETMAP_ONLINE_SET = 16,
    NETMAP_CAPS_SET = 32,
    NETMAP_SEEN_DEFERRED = 64 /* on a stored peer: the session cleared its published LastSeen */
};
struct nm_field {
    const char *name;
    uint16_t offset;
    uint8_t type, schema, bit, json_required;
};
struct nm_layout {
    const struct nm_field *fields;
    uint16_t size;
    uint8_t count, scalar;
};
/* Indexed by enum nm_schema; schemas without fields have empty entries. */
extern const struct nm_layout netmap_layouts[NETMAP_S_COUNT];
/* The two fields of a map entry (NETMAP_S_FILTER_GROUP, NETMAP_S_ROUTE, NETMAP_S_CHANGE), which
 * the parser fills by role: the key from the member name, the value from the member. A
 * NETMAP_S_ID_ITEM is a NETMAP_S_CHANGE's key alone. */
enum {
    NETMAP_ENTRY_KEY,
    NETMAP_ENTRY_VALUE
};
/* The response being parsed, from a netmap's first netmap_feed to its netmap_end or
 * netmap_abort (or netmap_init, which drops it). One thread runs one parse at a time, so
 * netmap.c keeps the only one, hands it to the parser as the JSON callback's context, and
 * zeroes it when the response ends. The JSON parser (netmap.c), the open frames
 * (netmap_parse.c) and the metadata and debug scratch stay with their owners, which start
 * them afresh for each response. The first error is the map's own (struct netmap error). */
struct netmap_parse {
    struct netmap *map;          /* the netmap the response belongs to, or NULL */
    nm_off root;                 /* the response's root object in the staging bank */
    struct nm_response response; /* the decoded response, once netmap_end commits it */
    uint8_t depth;               /* netmap_parse.c's open frames */
    uint8_t hash_depth;          /* the depth of the node member feeding full_hash, or 0 */
    uint8_t filter_update;       /* the response carries PacketFilter or PacketFilters */
    uint8_t ssh_update;          /* the response carries SSHPolicy */
    /* netmap_metadata.c: the depth where the kept member being copied ends (0: none), where
     * its copy goes, whether it is one raw value, and what happens to the current member. */
    uint8_t metadata_depth, metadata_raw, metadata_keep;
    nm_off metadata_node;
};

/* FNV-1a 64: the node hash patchify compares, and exit-node steering's rendezvous hash. */
#define NETMAP_FNV_OFFSET UINT64_C(14695981039346656037)
#define NETMAP_FNV_PRIME UINT64_C(1099511628211)
static inline uint64_t netmap_fnv1a(uint64_t h, const void *bytes, size_t n)
{
    const uint8_t *b = bytes;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * NETMAP_FNV_PRIME;
    return h;
}
/* The published object at off, or NULL for 0. Outside src/netmap, netmap_at reads records only
 * through typed references. */
const void *netmap_at_off(const struct netmap *m, nm_off off);
/* A pointer into the staging bank, which the parser and apply write. The schema walkers use it;
 * code that holds a typed reference uses netmap_stage_at. */
static inline void *netmap_stage(struct netmap *m, nm_off off)
{
    return m->bank[1 - m->published] + off;
}
/* The next link of the staged record at off, which every record keeps first (struct nm_list), for
 * code that walks a list of any kind. */
static inline nm_off *netmap_stage_link(struct netmap *m, nm_off off)
{
    return netmap_stage(m, off);
}
/* netmap_stage_<kind>, one per record kind: the staged record r names, for the parser and apply to
 * write. Unlike netmap_at, r must name one. Call them through netmap_stage_at. */
#define NETMAP_STAGE_AT(kind) \
    static inline struct nm_##kind *netmap_stage_##kind(struct netmap *m, \
                                                        struct nm_##kind##_ref r) \
    { \
        return netmap_stage(m, r.off); \
    }
NETMAP_RECORD_KINDS(NETMAP_STAGE_AT)
NETMAP_STAGE_AT(change)
#undef NETMAP_STAGE_AT
/* The staged record ref names, of the kind ref's type names, as netmap_at reads a published one:
 * netmap_stage_at(m, r->self) is a struct nm_node *. */
#define netmap_stage_at(m, ref) \
    _Generic((ref), \
        struct nm_text_ref: netmap_stage_text, \
        struct nm_prefix_ref: netmap_stage_prefix, \
        struct nm_endpoint_ref: netmap_stage_endpoint, \
        struct nm_hostinfo_ref: netmap_stage_hostinfo, \
        struct nm_node_ref: netmap_stage_node, \
        struct nm_user_ref: netmap_stage_user, \
        struct nm_resolver_ref: netmap_stage_resolver, \
        struct nm_route_ref: netmap_stage_route, \
        struct nm_record_ref: netmap_stage_record, \
        struct nm_dns_ref: netmap_stage_dns, \
        struct nm_derp_node_ref: netmap_stage_derp_node, \
        struct nm_region_ref: netmap_stage_region, \
        struct nm_derp_ref: netmap_stage_derp, \
        struct nm_filter_addr_ref: netmap_stage_filter_addr, \
        struct nm_filter_rule_ref: netmap_stage_filter_rule, \
        struct nm_filter_group_ref: netmap_stage_filter_group, \
        struct nm_change_ref: netmap_stage_change)((m), (ref))
/* The length of the intrusive list starting at o in bank. */
static inline size_t netmap_list_count(const uint8_t *bank, nm_off o)
{
    size_t n = 0;
    for (; o; o = *(const nm_off *)(bank + o))
        n++;
    return n;
}
/* Zeroed, 8-byte aligned staging storage. Returns 0 and sets NETMAP_OVERFLOW
 * when the bank is full. */
nm_off netmap_alloc(struct netmap *m, size_t size);
/* The ID of the staged node or user at off. */
int64_t netmap_staged_id(struct netmap *m, nm_off off);
/* The link to the first element of a staged list of nodes or users, sorted by ID, whose ID
 * is at least id. */
nm_off *netmap_find(struct netmap *m, nm_off *first, int64_t id);
/* netmap_apply.c: applies the parsed response r to the staged state, ending with
 * netmap_apply_changes. */
void netmap_apply_response(struct netmap *m, struct nm_response *r, int watch);
#ifndef UTS_OMIT_DEBUG
int netmap_end_candidate(struct netmap *m);
#endif
/* netmap_delta.c: applies r's OnlineChange, PeerSeenChange and PeersChangedPatch to the
 * staged peers, unless it carried a full peer list. */
void netmap_watch_begin(const struct netmap *m, unsigned old_bank, int in_place);
void netmap_watch_user(struct nm_user_ref user);
void netmap_watch_upsert(struct nm_node_ref node);
void netmap_watch_commit(struct netmap *m, const struct nm_response *r, int full);
/* Announces m whole, with nothing removed: what a map loaded from the cache tells watchers. */
void netmap_watch_full(const struct netmap *m);
int netmap_publishes_full_map(struct netmap *m, const struct nm_response *r);
void netmap_apply_changes(struct netmap *m, struct nm_state *state, const struct nm_response *r,
                          int live);
/* Records what a validated response r changes, before it publishes. Returns the response's
 * own NETMAP_CHANGED_* classes. */
unsigned netmap_note_changes(struct netmap *m, const struct nm_response *r);
/* A response r of per-peer changes alone, rooted at root in the staging bank, applies to the
 * published bank itself instead of a fresh copy. Returns 1 after making the published bank
 * the staging one, with the response copied into it and r replaced by the copy; 0 to stage
 * as usual. */
int netmap_stage_in_place(struct netmap *m, nm_off root, struct nm_response *r);
/* Discard the staging bank's lookup entries at a bank switch or response end. */
void netmap_intern_reset(void);
/* Store n bytes plus a NUL in the staging bank, sharing identical strings. */
struct nm_str netmap_copy_string(struct netmap *m, const char *s, size_t n);
/* Share the prefix list just staged at first with an equal one staged earlier, giving its
 * bytes back when it is the bank's last allocation. Returns the offset to keep. */
nm_off netmap_intern_staged_prefixes(struct netmap *m, nm_off first);
/* Index the staging bank's existing peers after reversing the banks for an in-place delta. */
void netmap_intern_existing_peers(struct netmap *m);
/* Clones the value of the given schema at old in the active bank into the staging bank,
 * with everything it reaches; 0 for none or on overflow. */
nm_off netmap_schema_clone(struct netmap *m, nm_off old, enum nm_schema schema);
/* Points list at clones of its elements, ending the copied chain. */
void netmap_schema_clone_list(struct netmap *m, nm_off *first, enum nm_schema schema);
/* Whether f, a NETMAP_S_NODE field, is one a PeersChangedPatch carries: NETMAP_S_PATCH stores
 * into the same nm_node offset. patchify compares these itself (NodeID by the lookup that pairs
 * nodes). */
int netmap_schema_patchable(const struct nm_field *f);
/* Whether two staged values are equal by value, never by arena offset. For NETMAP_S_NODE it
 * compares only fields a patch cannot carry. */
int netmap_schema_equal(struct netmap *m, nm_off a, nm_off b, enum nm_schema schema);
/* NETMAP_META_KEYS' JSON names, indexed by enum nm_meta. */
extern const char *const netmap_metadata_keys[NM_META_COUNT];
/* In a node's metadata text, the kept member k, or NULL when it is absent or null. */
const char *netmap_metadata_member(const char *text, size_t n, enum nm_meta k, size_t *len);
/* One JSON token as the parser hands it to netmap_scalar. */
struct nm_tok {
    enum json_tok t;
    const char *s;
    size_t n;
    int truncated;
};
/* A cache replay marks its publication and ignores ControlTime. */
#ifndef UTS_OMIT_CACHENETMAP
static inline void netmap_cache_removed(struct nm_change *change, nm_off node)
{
    change->removed_node.off = node;
}
static inline void netmap_cache_note(struct netmap *m)
{
    m->from_cache = m->replaying;
}
static inline int netmap_replaying(const struct netmap *m)
{
    return m->replaying;
}
#else
static inline void netmap_cache_removed(struct nm_change *change, nm_off node)
{
    (void)change;
    (void)node;
}
static inline void netmap_cache_note(struct netmap *m)
{
    (void)m;
}
static inline int netmap_replaying(const struct netmap *m)
{
    (void)m;
    return 0;
}
#endif
/* Rule capture (netmap_rule_capture.c), built with debug or cachenetmap and a no-op
 * without both. It keeps each filter rule's JSON in rule_json for
 * debug-packet-filter-rules and the netmap cache. */
#if !defined(UTS_OMIT_DEBUG) || !defined(UTS_OMIT_CACHENETMAP)
void netmap_rule_capture_begin(struct netmap_parse *p, nm_off rule);
int netmap_rule_capture_token(struct netmap_parse *p, const struct nm_tok *k);
#else
static inline void netmap_rule_capture_begin(struct netmap_parse *p, nm_off rule)
{
    (void)p;
    (void)rule;
}
static inline int netmap_rule_capture_token(struct netmap_parse *p, const struct nm_tok *k)
{
    (void)p;
    (void)k;
    return 0;
}
#endif
/* Stores scalar token k into field f of the staged object; null leaves it unset.
 * Returns 0, or -1 for a malformed value or (with m->error set) overflow. */
int netmap_scalar(struct netmap *m, nm_off object, const struct nm_field *f,
                  const struct nm_tok *k);
/* json_parser callback that parses a MapResponse into the staging bank; ctx is the
 * struct netmap_parse. Nonzero stops the parse; the map's error tells overflow from
 * malformed input. */
void netmap_ping_scratch(struct netmap *m);
struct nm_str netmap_take_blob(struct netmap *m, const char *text, size_t n);
int netmap_parse_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated);
/* netmap_limit.c: after apply, fails a staged map with more than NETMAP_MAX_PEERS peers with
 * NETMAP_TOO_MANY_PEERS. */
void netmap_limit_check(struct netmap *m);
/* Half the backing store is live; every address takes at least one nm_prefix.
 * Round twice that bound up to a power of two for linear probing. netmap_init caps a
 * bank at NETMAP_SOURCE_BANK_BYTES, so the index holds every address a bank can store. */
#define NETMAP_STORE_ADDRESSES (NETMAP_STORE_BYTES / 2 / sizeof(struct nm_prefix))
#define NETMAP_SOURCE_SLOTS (1u << (32 - __builtin_clz(2u * (unsigned)NETMAP_STORE_ADDRESSES - 1)))
#define NETMAP_SOURCE_MAX (NETMAP_SOURCE_SLOTS / 2)
#define NETMAP_SOURCE_BANK_BYTES (NETMAP_SOURCE_MAX * sizeof(struct nm_prefix))
/* Publish visible peers and their exact-address index together. */
void netmap_source_publish(struct netmap *m);
/* netmap_policy.c: recompute the policy state after the peers or rules change. */
void netmap_policy_publish(struct netmap *m);
/* Tee the Node members LocalAPI writes verbatim into bounded metadata, and
 * CapMap into capmap, while its routing fields are decoded normally. Called
 * before changing the parser's frames. */
int netmap_metadata_token(struct netmap_parse *p, const struct nm_tok *k);
int netmap_metadata_patch_signature(struct netmap *m, struct nm_node *node,
                                    const struct nm_node *patch);
void netmap_metadata_begin(struct netmap_parse *p, nm_off node);
struct nm_str netmap_legacy_health(struct netmap *m, struct nm_text_list list);
struct nm_str netmap_display_messages_apply(struct netmap *m, struct nm_str patch);
void netmap_metadata_raw(struct netmap_parse *p, nm_off target, const struct nm_tok *k, size_t cap);
void netmap_metadata_legacy_caps(struct netmap *m, struct nm_node *node);
/* netmap_filter.c: hidden peers rejoin the staged peers before a response applies, and the
 * filter splits them out again once it is published. Only tailnet lock filters peers. */
#ifndef UTS_OMIT_TAILNETLOCK
void netmap_filter_unhide(struct netmap *m);
void netmap_filter_run(struct netmap *m);
#else
static inline void netmap_filter_unhide(struct netmap *m)
{
    (void)m;
}
static inline void netmap_filter_run(struct netmap *m)
{
    (void)m;
}
#endif
/* The staged lists of peers: the published ones, and those only tailnet lock hides. */
#ifndef UTS_OMIT_TAILNETLOCK
#define NETMAP_PEER_LISTS 2
#else
#define NETMAP_PEER_LISTS 1
#endif
/* TKAInfo is read for tailnet lock and for the debug netmap's TKAEnabled and TKAHead. */
#if !defined(UTS_OMIT_TAILNETLOCK) || !defined(UTS_OMIT_DEBUG)
#define NETMAP_TKA 1
#else
#define NETMAP_TKA 0
#endif
/* netmap_lock.c: stages the per-bank TKAInfo and hidden peers beside the state, empty for a
 * fresh session, before stage_state clones the hidden list with the others. */
void netmap_lock_stage(struct netmap *m);
#endif

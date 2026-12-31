/* Compact routing fields and bounded non-routing JSON metadata: the two-bank arena, its
 * accessors and lookups, and the feed/end transaction that stages and commits a response.
 * Commit rules ported from Tailscale control/controlclient/map.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/pages.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_limit.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The last struct netmap commit stamp handed out, shared by every netmap so that one
 * initialised again never repeats a stamp a reader may still hold. */
static uint32_t netmap_commits;

#ifndef UTS_OMIT_DEBUG
uint32_t netmap_commit_id(const struct netmap *m)
{
    return m ? m->commit : 0;
}
#endif
nm_off netmap_alloc(struct netmap *m, size_t size)
{
    unsigned b = 1 - m->published;
    size = (size + 7) & ~(size_t)7;
    if (size > m->bank_size - m->bank_used[b]) {
        m->error = NETMAP_OVERFLOW;
        m->limit_exceeded = NETMAP_LIMIT_MEMORY;
        return 0;
    }
    nm_off off = m->bank_used[b];
    m->bank_used[b] += (uint32_t)size;
    memset(netmap_stage(m, off), 0, size);
    return off;
}
void netmap_init(struct netmap *m, void *mem, size_t memlen)
{
    memset(m, 0, sizeof *m);
    size_t pad = (8 - (uintptr_t)mem % 8) % 8;
    if (memlen < pad)
        memlen = pad;
    memlen -= pad;
    size_t cap = (memlen / 2) & ~(size_t)7;
    if (cap > NETMAP_SOURCE_BANK_BYTES) /* the most a full source index covers */
        cap = NETMAP_SOURCE_BANK_BYTES;
    m->bank_size = (uint32_t)cap;
    m->bank[0] = (uint8_t *)mem + pad;
    m->bank[1] = m->bank[0] + cap;
    m->bank_used[0] = m->bank_used[1] = 8;
    m->changes.what = NETMAP_CHANGED_ALL;
    m->commit = ++netmap_commits;
    netmap_abort(m); /* a response m was parsing goes with the old map */
}
void netmap_set_time(struct netmap *m, int64_t seconds, uint32_t nanoseconds)
{
    m->received = (struct gotime){seconds + GO_UNIX_OFFSET, nanoseconds, 0, 1};
}
#ifndef UTS_OMIT_CACHENETMAP
/* A replay ends with the map announced whole, as ipnlocal's SetControlClientStatus sends a
 * netmap loaded from its disk cache, whatever its last cached response changed. */
void netmap_set_replaying(struct netmap *m, int replaying)
{
    if (m->replaying && !replaying && m->from_cache)
        netmap_watch_full(m);
    m->replaying = replaying != 0;
}
#endif
struct gotime netmap_control_now(const struct netmap *m, struct gotime local)
{
    if (!m->control_time.present || !m->control_observed.present)
        return local;
    int64_t ns = (int64_t)local.nsec + m->control_time.nsec - m->control_observed.nsec;
    local.sec += m->control_time.sec - m->control_observed.sec + ns / 1000000000;
    ns %= 1000000000;
    if (ns < 0) {
        ns += 1000000000;
        local.sec--;
    }
    local.nsec = (uint32_t)ns;
    return local;
}
const struct nm_state *netmap_state(const struct netmap *m)
{
    return &m->state[m->published];
}
const void *netmap_at_off(const struct netmap *m, nm_off off)
{
    return off ? m->bank[m->published] + off : NULL;
}
#define NETMAP_RECORD_AT(kind) \
    const struct nm_##kind *netmap_##kind##_at(const struct netmap *m, struct nm_##kind##_ref r) \
    { \
        return netmap_at_off(m, r.off); \
    }
NETMAP_RECORD_KINDS(NETMAP_RECORD_AT)
#undef NETMAP_RECORD_AT
/* The string str names in bank, or "" for none. */
static const char *bank_string(const uint8_t *bank, struct nm_str str)
{
    return str.len ? (const char *)bank + str.off : "";
}
const char *netmap_string(const struct netmap *m, struct nm_str str)
{
    return bank_string(m->bank[m->published], str);
}
const char *netmap_node_cap(const struct netmap *m, const struct nm_node *node, const char *cap,
                            size_t *len)
{
    return node ? json_value_member(netmap_string(m, node->capmap), node->capmap.len, cap, len)
                : NULL;
}
int netmap_node_has_cap(const struct netmap *m, const struct nm_node *node, const char *cap)
{
    size_t len;
    return netmap_node_cap(m, node, cap, &len) != NULL;
}
const struct nm_user *netmap_user(const struct netmap *m, int64_t id)
{
    const struct nm_user *u = m ? netmap_first(m, netmap_state(m)->users) : NULL;
    while (u && u->id != id)
        u = netmap_next(m, u);
    return u;
}
const struct nm_region *netmap_regions(const struct netmap *m)
{
    const struct nm_derp *d = m ? netmap_at(m, netmap_state(m)->derp) : NULL;
    return d ? netmap_first(m, d->regions) : NULL;
}
const struct nm_region *netmap_region(const struct netmap *m, int64_t id)
{
    const struct nm_region *g = netmap_regions(m);
    while (g && g->region_id != id)
        g = netmap_next(m, g);
    return g;
}
void netmap_magic_dns_suffix(const struct netmap *m, char *out, size_t cap)
{
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    const char *name = self ? netmap_string(m, self->name) : "";
    const char *dot = strchr(name, '.');
    const char *s = dot && dot[1] ? dot + 1 : name;
    size_t n = strlen(s);
    if (n && s[n - 1] == '.')
        n--;
    fmt(out, cap, "%.*s", (int)n, s);
}

/* One parse runs at a time, so every netmap shares the parse, the JSON parser and its token
 * scratch. Pages past the longest token seen stay untouched, and the rest go back to Linux
 * when the parse ends. */
static struct netmap_parse parse;
static struct json_parser parser;
static _Alignas(PAGES_MIN_SIZE) char token_scratch[NETMAP_TOKEN_MAX];

/* Decode the large JSON string directly into the unused part of the staging bank.
 * Its scalar either takes the string in place or leaves those bytes free. */
void netmap_ping_scratch(struct netmap *m)
{
    uint32_t used = m->bank_used[1 - m->published];
    size_t cap = m->bank_size - used;
    size_t max = 4 * (((size_t)NETMAP_C2N_REQUEST_MAX + 2) / 3);
    if (cap > sizeof token_scratch && max > sizeof token_scratch) {
        parser.scratch = netmap_stage(m, used);
        parser.cap = max < cap ? max : cap - 1;
    }
}

struct nm_str netmap_take_blob(struct netmap *m, const char *text, size_t n)
{
    uint32_t *used = &m->bank_used[1 - m->published];
    char *tail = netmap_stage(m, *used);
    if (!n || text != tail)
        return netmap_copy_string(m, text, n);
    nm_off off = *used;
    *used += (uint32_t)((n + 8) & ~(size_t)7);
    tail[n] = 0;
    return (struct nm_str){.off = off, .len = (uint32_t)n};
}

static int parse_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    if (UTS_HAS_C2N && UTS_HAS_DEBUG && s != token_scratch) {
        parser.scratch = token_scratch;
        parser.cap = sizeof token_scratch;
    }
    return netmap_parse_token(ctx, t, s, n, truncated);
}

void netmap_discard_inactive(const struct netmap *m)
{
    if (!m->bank_size || parse.map == m || (m->ping && m->ping_bank != m->published))
        return;
    (void)pages_discard(m->bank[1 - m->published], m->bank_size);
}

static void begin(struct netmap *m)
{
    parse.map = m;
    m->ping = 0;
    m->bank_used[1 - m->published] = 8;
    m->limit_exceeded = 0;
    if (m->bank_size < 8) {
        m->error = NETMAP_OVERFLOW;
        m->limit_exceeded = NETMAP_LIMIT_MEMORY;
        return;
    }
    json_init(&parser, token_scratch, sizeof token_scratch, parse_token, &parse);
}
/* Starts m's response unless it has one; NETMAP_BUSY while another map's is in progress. */
static int claim(struct netmap *m)
{
    if (parse.map == m)
        return 0;
    if (parse.map)
        return NETMAP_BUSY;
    begin(m);
    return 0;
}
/* Copy the published state into the staging bank, after the parsed response r:
 * nothing reads it before apply, and KeepAlive never needs it. */
static void stage_state(struct netmap *m, const struct nm_response *r)
{
    struct nm_state *dst = &m->state[1 - m->published];
    const struct nm_state *src = &m->state[m->published];
    *dst = *src;
    /* A replacement is already staged. Copying the discarded node can double
     * a large Hostinfo's arena cost before apply installs the replacement. */
    dst->self.off = r->self.off ? 0 : netmap_schema_clone(m, src->self.off, NETMAP_S_NODE);
    dst->dns.off = netmap_schema_clone(m, src->dns.off, NETMAP_S_DNS);
    dst->derp.off = netmap_schema_clone(m, src->derp.off, NETMAP_S_DERP);
    nm_off *hidden = &m->hidden_peers[1 - m->published].first.off;
    if (r->peers.first.off) /* a full Peers list replaces them: copies would double the peak */
        dst->peers.first.off = *hidden = 0;
    netmap_schema_clone_list(m, &dst->peers.first.off, NETMAP_S_NODE);
    netmap_schema_clone_list(m, &dst->users.first.off, NETMAP_S_USER);
    netmap_schema_clone_list(m, &dst->filters.first.off, NETMAP_S_FILTER_GROUP);
    if (NETMAP_PEER_LISTS > 1)
        netmap_schema_clone_list(m, hidden, NETMAP_S_NODE);
    netmap_filter_unhide(m);
    dst->domain = netmap_copy_string(m, netmap_string(m, src->domain), src->domain.len);
    if (!r->display_messages.len)
        dst->display_messages = netmap_copy_string(m, netmap_string(m, src->display_messages),
                                                   src->display_messages.len);
    if ((UTS_HAS_DEBUG || UTS_HAS_CACHENETMAP || UTS_HAS_HEALTH) && !r->health.nonnil)
        dst->legacy_health =
            netmap_copy_string(m, netmap_string(m, src->legacy_health), src->legacy_health.len);
    if (!r->domain_audit_log_id.len)
        dst->domain_audit_log_id = netmap_copy_string(m, netmap_string(m, src->domain_audit_log_id),
                                                      src->domain_audit_log_id.len);
    dst->ssh_policy = netmap_copy_string(m, netmap_string(m, src->ssh_policy), src->ssh_policy.len);
    dst->client_version =
        netmap_copy_string(m, netmap_string(m, src->client_version), src->client_version.len);
}
/* Unless a size limit caused it, an overflow in a response that updates the packet filter,
 * or any failure in one that updates the SSH policy, latches that policy to deny-all. */
static void latch_overflow(struct netmap *m, int error)
{
    if (!m->limit_exceeded && error == NETMAP_OVERFLOW && parse.filter_update)
        m->filter_overflow = 1;
    if (!m->limit_exceeded && error < 0 && parse.ssh_update)
        m->ssh_overflow = 1;
}
int netmap_feed(struct netmap *m, const uint8_t *json, size_t n)
{
    if (claim(m))
        return NETMAP_BUSY;
    /* Timestamp spellings are not normalized; Go marshals them deterministically. */
    if (!m->error && json_feed(&parser, json, n) < 0 && !m->error)
        m->error = NETMAP_INVALID;
    latch_overflow(m, m->error);
    return m->error;
}

/* Sorted intrusive maps avoid callbacks and make replacement/removal bounded by
 * the number of stored peers, with no auxiliary index allocation. */
_Static_assert(offsetof(struct nm_node, id) == offsetof(struct nm_user, id),
               "nodes and users keep their IDs at one offset, so one lookup serves both lists");
int64_t netmap_staged_id(struct netmap *m, nm_off off)
{
    return *(const int64_t *)((const uint8_t *)netmap_stage(m, off) + offsetof(struct nm_node, id));
}
nm_off *netmap_find(struct netmap *m, nm_off *first, int64_t id)
{
    nm_off *p = first;
    while (*p && netmap_staged_id(m, *p) < id)
        p = netmap_stage_link(m, *p);
    return p;
}
#ifndef UTS_OMIT_LOGTAIL
int netmap_disable_logtail(const struct netmap *m)
{
    return m->disable_logtail;
}
#endif

/* KeepAlive ignores all decoded updates. A session's first other response
 * starts from an empty map and must carry Node, as Go's mapSession. */
static int commit(struct netmap *m, int live)
{
    struct nm_response *r = &parse.response;
    *r = *(struct nm_response *)netmap_stage(m, parse.root);
    if (r->keepalive)
        return 0;
    if (m->new_session && !r->self.off)
        return NETMAP_NO_NODE;
    unsigned old_bank = m->published;
    int in_place = netmap_stage_in_place(m, parse.root, r);
    if (!in_place)
        netmap_lock_stage(m);
    if (m->new_session)
        m->state[1 - m->published] = (struct nm_state){0};
    else if (!in_place) {
        stage_state(m, r);
        if (m->limit_exceeded == NETMAP_LIMIT_MEMORY)
            m->limit_exceeded = NETMAP_LIMIT_UPDATE;
    }
    if (m->error)
        return m->error;
    if (live)
        netmap_watch_begin(m, old_bank, in_place);
    netmap_apply_response(m, r, live);
    netmap_limit_check(m);
    if (m->error)
        return m->error;
    if (r->ssh_policy_set)
        m->ssh_overflow = r->ssh_policy_invalid;
    unsigned what = netmap_note_changes(m, r);
    netmap_cache_note(m);
    int full = netmap_publishes_full_map(m, r);
    m->published = 1 - m->published;
    if (live)
        netmap_watch_commit(m, r, full);
    m->new_session = 0;
    if (!in_place) {
        m->compacted_used = m->bank_used[m->published];
        m->commit = ++netmap_commits;
    }
    /* Presence and paths preserve addresses in place, but a filter can change their owners. */
    if (live && (!in_place || !what || (what & NETMAP_CHANGED_ALL) || m->peer_filter))
        netmap_source_publish(m);
    netmap_policy_publish(m);
    /* Only a complete replacement (PacketFilter, or PacketFilters with "*": null) clears the
     * overflow latch: a partial group update would sit on top of a stale permissive policy. */
    if (r->filter_replaced)
        m->filter_overflow = 0;
    return 1;
}
static int finish(struct netmap *m, int live)
{
    if (claim(m))
        return NETMAP_BUSY;
    if (!m->error && json_feed(&parser, NULL, 0) != JSON_DONE && !m->error)
        m->error = NETMAP_INVALID;
    int result = m->error ? m->error : commit(m, live);
    const struct nm_response *r = &parse.response;
    netmap_note_debug(m, r, result == 1);
    if (result >= 0 && r->control_time.present && !netmap_replaying(m) &&
        (r->control_time.sec || r->control_time.nsec)) {
        m->control_time = r->control_time;
        m->control_observed = m->received;
    }
    latch_overflow(m, result);
    /* A published response swapped banks; KeepAlive left its data staged. */
    m->ping = result >= 0 ? r->ping : 0;
    m->ping_bank = (uint8_t)(result == 1 ? m->published : 1 - m->published);
    netmap_abort(m);
    return result;
}
int netmap_end(struct netmap *m)
{
    return finish(m, 1);
}
#ifndef UTS_OMIT_DEBUG
int netmap_end_candidate(struct netmap *m)
{
    return finish(m, 0);
}
#endif
int netmap_ping(const struct netmap *m, struct netmap_ping *out)
{
    if (!m->ping || parse.map == m)
        return 0;
    const uint8_t *bank = m->bank[m->ping_bank];
    const struct nm_ping *p = (const struct nm_ping *)(bank + m->ping);
    out->url = bank_string(bank, p->url);
    out->types = bank_string(bank, p->types);
    out->ip = bank_string(bank, p->ip);
    struct nm_str payload = p->payload;
    if (UTS_HAS_C2N && UTS_HAS_DEBUG && payload.len > NETMAP_TOKEN_MAX &&
        strcmp(out->types, "c2n") != 0)
        payload = (struct nm_str){0};
    out->payload = bank_string(bank, payload);
    out->payload_len = payload.len;
    out->url_is_noise = p->url_is_noise;
    out->log = p->log;
    return 1;
}
void netmap_abort(struct netmap *m)
{
    if (parse.map != m)
        return;
    netmap_intern_reset();
    (void)pages_discard(token_scratch, sizeof token_scratch);
    parse = (struct netmap_parse){0};
    m->error = 0;
}
void netmap_reset(struct netmap *m)
{
    m->new_session = 1;
}

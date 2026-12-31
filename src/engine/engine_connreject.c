/* Connection-rejection aggregation and TCP pendopen diagnostics, after net/connreject
 * and wgengine/pendopen.go. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "engine/engine_connreject.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "engine/engine_tsmp.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "proto/json_write.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum {
    REJECTS_PER_DIRECTION = 256,
    REJECTS_PENDING_MAX = 1024,
    REJECTS_OPEN_MS = 5000,
    REJECT_SOURCE_TSMP_RECV = 1,
    REJECT_SOURCE_TSMP_SENT,
    REJECT_SOURCE_TIMEOUT,
    REJECT_NO_PEER = 0x100,
    REJECT_UNREACHABLE,
    REJECT_TIMEOUT,
};

struct reject_flow {
    struct netaddr src, dst;
};
struct reject_event {
    struct reject_flow flow;
    struct timespec first, last;
    uint64_t sequence;
    uint32_t count;
    uint16_t reason;
    uint8_t proto, source, maybe_broken;
};
struct reject_history {
    struct reject_event events[REJECTS_PER_DIRECTION];
    size_t count;
};
struct reject_pending {
    struct reject_flow flow;
    uint64_t until;
    uint8_t problem;
};

static void expire(struct loop_timer *timer);
static struct reject_history reject_incoming, reject_outgoing;
static struct reject_pending reject_pending[REJECTS_PENDING_MAX];
static size_t reject_pending_count;
static struct loop_timer reject_timer = {.cb = expire};
static int reject_enabled;
static uint64_t reject_sequence;

void engine_connreject_configure(const struct netmap *nm)
{
    int enabled = nm && netmap_node_has_cap(nm, netmap_self(nm), "debug-conn-reject");
    if (enabled != reject_enabled)
        log_printf("connreject: %s via NodeAttrConnReject", enabled ? "enabled" : "disabled");
    reject_enabled = enabled;
}

static const struct netaddr *peer_addr(const struct reject_event *e)
{
    return e->source == REJECT_SOURCE_TSMP_SENT ? &e->flow.src : &e->flow.dst;
}

static void note(struct reject_event event)
{
    struct reject_history *history =
        event.source == REJECT_SOURCE_TSMP_SENT ? &reject_incoming : &reject_outgoing;
    size_t i;
    for (i = 0; i < history->count; i++) {
        const struct reject_event *old = &history->events[i];
        if (old->proto == event.proto && old->reason == event.reason &&
            netaddr_ip_equal(peer_addr(old), peer_addr(&event)))
            break;
    }
    event.sequence = ++reject_sequence;
    event.last = loop_wall_clock();
    event.first = event.last;
    event.count = 1;
    if (i < history->count) {
        event.count += history->events[i].count;
        event.first = history->events[i].first;
    } else if (i == REJECTS_PER_DIRECTION) {
        i = 0;
    } else {
        history->events[history->count++] = event;
        return;
    }
    memmove(history->events + i, history->events + i + 1, (history->count - i - 1) * sizeof event);
    history->events[history->count - 1] = event;
}

void engine_connreject_sent(const struct packet *q, uint8_t reason)
{
    if (reject_enabled)
        note((struct reject_event){.flow = {q->src, q->dst},
                                   .reason = reason,
                                   .proto = q->proto,
                                   .source = REJECT_SOURCE_TSMP_SENT});
}

static size_t pending_index(const struct netaddr *src, const struct netaddr *dst)
{
    for (size_t i = 0; i < reject_pending_count; i++)
        if (netaddr_equal(&reject_pending[i].flow.src, src) &&
            netaddr_equal(&reject_pending[i].flow.dst, dst))
            return i;
    return reject_pending_count;
}

static void pending_remove(size_t index)
{
    reject_pending_count--;
    memmove(reject_pending + index, reject_pending + index + 1,
            (reject_pending_count - index) * sizeof *reject_pending);
}

void engine_connreject_recv(const struct packet *q, const uint8_t *body, size_t len)
{
    if (!UTS_HAS_DEBUG)
        return;
    struct reject_event event = {.flow = {q->dst, q->src},
                                 .proto = body[1],
                                 .reason = body[2],
                                 .source = REJECT_SOURCE_TSMP_RECV,
                                 .maybe_broken = len > ENGINE_TSMP_REJECT_LEN && (body[7] & 1)};
    event.flow.src.port = be16(body + 3);
    event.flow.dst.port = be16(body + 5);
    if (event.proto == PROTO_TCP) {
        size_t i = pending_index(&event.flow.src, &event.flow.dst);
        if (i < reject_pending_count) {
            if (event.maybe_broken)
                reject_pending[i].problem = body[2];
            else
                pending_remove(i);
        }
    }
    if (reject_enabled)
        note(event);
}

void engine_connreject_reply(const struct packet *q)
{
    if (!UTS_HAS_DEBUG || q->proto != PROTO_TCP ||
        !(q->flags & (PACKET_TCP_FLAG_SYN | PACKET_TCP_FLAG_RST)))
        return;
    size_t i = pending_index(&q->dst, &q->src);
    if (i < reject_pending_count)
        pending_remove(i);
}

/* NetworkManager's Canonical connectivity probes do not warrant a timeout without a peer. */
static int os_probe(const struct netaddr *dst)
{
    if (dst->family != AF_INET || dst->port != 80)
        return 0;
    static const uint8_t canonical[][3] = {
        {91, 189, 89},   {91, 189, 91},   {91, 189, 92},  {91, 189, 93},  {91, 189, 94},
        {91, 189, 95},   {162, 213, 32},  {162, 213, 34}, {162, 213, 35}, {185, 125, 188},
        {185, 125, 189}, {185, 125, 190}, {194, 169, 254}};
    for (size_t i = 0; i < sizeof canonical / sizeof *canonical; i++)
        if (!memcmp(dst->ip, canonical[i], sizeof canonical[i]))
            return !engine_peer_for_ip(engine_running_map(), dst);
    return 0;
}

void engine_connreject_syn(const struct packet *q)
{
    if (!UTS_HAS_DEBUG || q->proto != PROTO_TCP ||
        (q->flags & (PACKET_TCP_FLAG_SYN | PACKET_TCP_FLAG_ACK)) != PACKET_TCP_FLAG_SYN ||
        os_probe(&q->dst) || pending_index(&q->src, &q->dst) < reject_pending_count)
        return;
    if (reject_pending_count == REJECTS_PENDING_MAX)
        return;
    reject_pending[reject_pending_count++] =
        (struct reject_pending){.flow = {q->src, q->dst}, .until = loop_now() + REJECTS_OPEN_MS};
    if (reject_pending_count == 1)
        loop_timer_set(&reject_timer, REJECTS_OPEN_MS);
}

void engine_connreject_clear_pending(void)
{
    reject_pending_count = 0;
    loop_timer_stop(&reject_timer);
}

/* If the installed routes miss, reference PeerForIP can still report some known peer. */
static const struct nm_node *known_peer(const struct netmap *nm, const struct netaddr *dst,
                                        int *bits)
{
    const struct nm_node *best = NULL;
    if (!nm)
        return NULL;
    for (const struct nm_node *n = netmap_first(nm, netmap_state(nm)->peers); n;
         n = netmap_next(nm, n)) {
        for (const struct nm_prefix *p = netmap_first(nm, n->allowed_ips); p;
             p = netmap_next(nm, p)) {
            if (p->prefix.bits > *bits && prefix_contains(&p->prefix, dst)) {
                *bits = p->prefix.bits;
                best = n;
            }
        }
    }
    return best;
}

static unsigned timeout_reason(const struct reject_pending *p)
{
    const struct netmap *nm = engine_running_map();
    const struct nm_node *peer = engine_peer_for_ip(nm, &p->flow.dst);
    int bits = -1;
    if (!peer)
        peer = known_peer(nm, &p->flow.dst, &bits);
    int unavailable = peer && !peer->wireguard_only &&
        (!peer->home_derp || key_disco_is_zero(netmap_node_disco_key(peer)));
    if (!unavailable && bits == 0)
        return 0;
    if (p->problem)
        return p->problem;
    if (!peer)
        return REJECT_NO_PEER;
    return unavailable || !engine_route_peer(&p->flow.dst) ? REJECT_UNREACHABLE : REJECT_TIMEOUT;
}

static void expire(struct loop_timer *timer)
{
    uint64_t now = loop_now();
    size_t i = 0;
    for (; i < reject_pending_count && reject_pending[i].until <= now; i++) {
        if (!reject_enabled)
            continue;
        const struct reject_pending *p = &reject_pending[i];
        unsigned reason = timeout_reason(p);
        if (reason)
            note((struct reject_event){.flow = p->flow,
                                       .reason = (uint16_t)reason,
                                       .proto = PROTO_TCP,
                                       .source = p->problem ? REJECT_SOURCE_TSMP_RECV
                                                            : REJECT_SOURCE_TIMEOUT});
    }
    reject_pending_count -= i;
    memmove(reject_pending, reject_pending + i, reject_pending_count * sizeof *reject_pending);
    if (reject_pending_count)
        loop_timer_set(timer, reject_pending[0].until - now);
}

static const char *reason_name(unsigned reason)
{
    switch (reason) {
    case ENGINE_TSMP_REJECT_ACL:
        return "acl";
    case ENGINE_TSMP_REJECT_SHIELDS:
        return "shields";
    case 'F':
        return "host-ip-forwarding";
    case 'W':
        return "host-firewall";
    case ENGINE_TSMP_REJECT_TRANSIT:
        return "app-connector-transit-ip-unknown";
    case REJECT_NO_PEER:
        return "no-peer";
    case REJECT_UNREACHABLE:
        return "peer-unreachable";
    case REJECT_TIMEOUT:
        return "timeout";
    default:
        return "unknown";
    }
}

static void event_time(struct json_w *w, const char *key, struct timespec time)
{
    char text[NETADDR_PORT_TEXT_MAX];
    fmt_time_local(text, sizeof text, time.tv_sec, (uint32_t)time.tv_nsec);
    json_key_str(w, key, text);
}

static void event_json(struct json_w *w, const struct reject_event *e, const char *dir)
{
    static const char *const source[] = {
        [REJECT_SOURCE_TSMP_SENT] = "tsmp_sent",
        [REJECT_SOURCE_TSMP_RECV] = "tsmp_recv",
        [REJECT_SOURCE_TIMEOUT] = "pendopen_timeout",
    };
    char text[NETADDR_PORT_TEXT_MAX];
    json_obj(w);
    event_time(w, "First", e->first);
    event_time(w, "Last", e->last);
    json_key_u64(w, "Count", e->count);
    json_key_str(w, "Direction", dir);
    json_key_u64(w, "Proto", e->proto);
    netaddr_format_port(&e->flow.src, text, sizeof text);
    json_key_str(w, "Src", text);
    netaddr_format_port(&e->flow.dst, text, sizeof text);
    json_key_str(w, "Dst", text);
    json_key_str(w, "Reason", reason_name(e->reason));
    json_key_str(w, "Source", source[e->source]);
    json_key_bool(w, "MaybeBroken", e->maybe_broken);
    json_obj_end(w);
}

enum {
    REJECT_BEGIN,
    REJECT_OUTGOING,
    REJECT_INCOMING
};

void engine_connreject_start(struct engine_connreject_cursor *c)
{
    *c = (struct engine_connreject_cursor){.last = reject_sequence};
}

int engine_connreject_step(struct json_w *w, struct engine_connreject_cursor *c)
{
    if (c->phase == REJECT_BEGIN) {
        json_obj(w);
        json_key_bool(w, "Enabled", reject_enabled);
        json_key(w, "Outgoing");
        json_arr(w);
        c->phase = REJECT_OUTGOING;
        return 1;
    }
    const struct reject_history *history =
        c->phase == REJECT_OUTGOING ? &reject_outgoing : &reject_incoming;
    for (size_t i = 0; i < history->count; i++) {
        const struct reject_event *event = &history->events[i];
        if (event->sequence > c->last)
            break;
        if (event->sequence <= c->after)
            continue;
        event_json(w, event, c->phase == REJECT_OUTGOING ? "outgoing" : "incoming");
        c->after = event->sequence;
        return 1;
    }
    json_arr_end(w);
    if (c->phase == REJECT_INCOMING) {
        json_obj_end(w);
        return 0;
    }
    json_key(w, "Incoming");
    json_arr(w);
    c->phase = REJECT_INCOMING;
    c->after = 0;
    return 1;
}

void engine_connreject_json(struct json_w *w)
{
    struct engine_connreject_cursor c;
    engine_connreject_start(&c);
    while (!w->overflow && engine_connreject_step(w, &c))
        ;
}

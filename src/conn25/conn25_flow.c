/* Keep the two directions of each conn25 flow and translate its packets.
 * After feature/conn25/{datapath,flowtable}.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>

enum {
    CONN25_FLOW_LIMIT = 256,
    CONN25_FLOW_BUCKETS = 256,
    CONN25_FLOW_IDLE_MS = 5 * 60 * 1000,
    CONN25_FLOW_SWEEP_MS = 3 * 60 * 1000
};
enum flow_direction {
    FLOW_FORWARD,
    FLOW_RETURN,
    FLOW_DIRECTIONS
};

struct conn25_flow {
    struct netaddr source, destination, translated;
    uint64_t seen;
    uint16_t next[FLOW_DIRECTIONS];
    uint8_t proto;
};

struct conn25_flows {
    struct conn25_flow flows[CONN25_FLOW_LIMIT + 1];
    uint16_t buckets[FLOW_DIRECTIONS][CONN25_FLOW_BUCKETS];
    uint16_t used;
};

static struct conn25_flows conn25_client_flows, conn25_connector_flows;
static struct loop_timer conn25_flow_timer;
static void sweep(struct loop_timer *timer);

static unsigned flow_bucket(const struct netaddr *src, const struct netaddr *dst, uint8_t proto)
{
    uint32_t a = netaddr_hash(src->family, src->ip) + src->port;
    uint32_t b = netaddr_hash(dst->family, dst->ip) + dst->port;
    return (a * 31 + b + proto) & (CONN25_FLOW_BUCKETS - 1);
}

static uint16_t flow_find(const struct conn25_flows *table, const struct packet *q,
                          enum flow_direction dir)
{
    unsigned bucket = flow_bucket(&q->src, &q->dst, q->proto);
    for (uint16_t i = table->buckets[dir][bucket]; i; i = table->flows[i].next[dir]) {
        const struct conn25_flow *f = &table->flows[i];
        const struct netaddr *src = dir == FLOW_FORWARD ? &f->source : &f->translated;
        const struct netaddr *dst = dir == FLOW_FORWARD ? &f->destination : &f->source;
        if (f->proto == q->proto && netaddr_equal(src, &q->src) && netaddr_equal(dst, &q->dst))
            return i;
    }
    return 0;
}

static uint16_t *flow_head(struct conn25_flows *table, const struct conn25_flow *f,
                           enum flow_direction dir)
{
    unsigned bucket = dir == FLOW_FORWARD ? flow_bucket(&f->source, &f->destination, f->proto)
                                          : flow_bucket(&f->translated, &f->source, f->proto);
    return &table->buckets[dir][bucket];
}

static void flow_remove(struct conn25_flows *table, uint16_t i)
{
    struct conn25_flow *f = &table->flows[i];
    for (enum flow_direction dir = FLOW_FORWARD; dir < FLOW_DIRECTIONS; dir++) {
        uint16_t *link = flow_head(table, f, dir);
        while (*link != i)
            link = &table->flows[*link].next[dir];
        *link = f->next[dir];
    }
    if (table == &conn25_client_flows)
        conn25_client_flow_close(&f->translated);
    f->source.family = 0;
}

static uint16_t flow_slot(struct conn25_flows *table)
{
    uint16_t oldest = 1;
    for (uint16_t i = 1; i <= table->used; i++) {
        if (!table->flows[i].source.family)
            return i;
        if (table->flows[i].seen < table->flows[oldest].seen)
            oldest = i;
    }
    if (table->used < CONN25_FLOW_LIMIT)
        return ++table->used;
    flow_remove(table, oldest);
    return oldest;
}

static void flow_add(struct conn25_flows *table, const struct packet *q, struct netaddr target)
{
    target.port = q->dst.port;
    const struct packet reply = {.src = target, .dst = q->src, .proto = q->proto};
    uint16_t collision = flow_find(table, &reply, FLOW_RETURN);
    if (collision)
        flow_remove(table, collision);
    uint16_t i = flow_slot(table);
    struct conn25_flow *f = &table->flows[i];
    *f = (struct conn25_flow){.source = q->src,
                              .destination = q->dst,
                              .translated = target,
                              .seen = loop_now(),
                              .proto = q->proto};
    for (enum flow_direction dir = FLOW_FORWARD; dir < FLOW_DIRECTIONS; dir++) {
        uint16_t *head = flow_head(table, f, dir);
        f->next[dir] = *head;
        *head = i;
    }
    if (table == &conn25_client_flows)
        conn25_client_flow_open(&target);
    if (!conn25_flow_timer.when) {
        conn25_flow_timer.cb = sweep;
        loop_timer_set(&conn25_flow_timer, CONN25_FLOW_SWEEP_MS);
    }
}

static void translate(struct packet *q, uint8_t *ip, const struct netaddr *target,
                      enum flow_direction dir)
{
    struct netaddr *addr = dir == FLOW_FORWARD ? &q->dst : &q->src;
    size_t offset =
        dir == FLOW_FORWARD ? packet_dst_offset(addr->family) : packet_src_offset(addr->family);
    packet_nat_rewrite(ip, q, offset, target->ip);
    memcpy(addr->ip, target->ip, netaddr_ip_len(addr->family));
}

static int flow_apply(struct conn25_flows *table, struct packet *q, uint8_t *ip,
                      enum flow_direction dir)
{
    uint16_t i = flow_find(table, q, dir);
    if (!i)
        return 0;
    struct conn25_flow *f = &table->flows[i];
    f->seen = loop_now();
    translate(q, ip, dir == FLOW_FORWARD ? &f->translated : &f->destination, dir);
    return 1;
}

static unsigned sweep_table(struct conn25_flows *table, uint64_t now)
{
    unsigned count = 0;
    for (uint16_t i = 1; i <= table->used; i++) {
        const struct conn25_flow *f = &table->flows[i];
        if (!f->source.family)
            continue;
        if (now - f->seen > CONN25_FLOW_IDLE_MS)
            flow_remove(table, i);
        else
            count++;
    }
    return count;
}

static void sweep(struct loop_timer *timer)
{
    uint64_t now = loop_now();
    unsigned client = sweep_table(&conn25_client_flows, now);
    unsigned connector = sweep_table(&conn25_connector_flows, now);
    if (client || connector)
        loop_timer_set(timer, CONN25_FLOW_SWEEP_MS);
    else
        loop_timer_stop(timer);
}

static void reset_table(struct conn25_flows *table)
{
    if (!table->used)
        return;
    memset(table->buckets, 0, sizeof table->buckets);
    table->used = 0;
}

void conn25_flows_reset(void)
{
    /* The profile reset also drops all client assignments. */
    reset_table(&conn25_client_flows);
    reset_table(&conn25_connector_flows);
    loop_timer_stop(&conn25_flow_timer);
}

static int supported(uint8_t proto)
{
    return proto == PROTO_TCP || proto == PROTO_UDP || proto == PROTO_ICMP4 || proto == PROTO_ICMP6;
}

enum conn25_packet_result conn25_from_tun(struct packet *q, uint8_t *ip)
{
    if (!supported(q->proto) || flow_apply(&conn25_client_flows, q, ip, FLOW_FORWARD) ||
        flow_apply(&conn25_connector_flows, q, ip, FLOW_RETURN))
        return CONN25_PACKET_ACCEPT;
    const struct netaddr *transit = conn25_transit_for_magic(&q->dst);
    if (transit) {
        flow_add(&conn25_client_flows, q, *transit);
        translate(q, ip, transit, FLOW_FORWARD);
        return CONN25_PACKET_ACCEPT;
    }
    enum conn25_pool_id pool = CONN25_V4_MAGIC + netaddr_slot(q->dst.family);
    return conn25_pool_contains(&conn25_config()->pools[pool], &q->dst) ? CONN25_PACKET_UNMAPPED
                                                                        : CONN25_PACKET_ACCEPT;
}

enum conn25_packet_result conn25_from_peer(struct packet *q, uint8_t *ip)
{
    if (!supported(q->proto) || flow_apply(&conn25_client_flows, q, ip, FLOW_RETURN) ||
        flow_apply(&conn25_connector_flows, q, ip, FLOW_FORWARD))
        return CONN25_PACKET_ACCEPT;
    const struct netaddr *real = conn25_real_for_transit(&q->src, &q->dst);
    if (!real)
        return conn25_transit_destination(&q->dst) ? CONN25_PACKET_UNMAPPED : CONN25_PACKET_ACCEPT;
    flow_add(&conn25_connector_flows, q, *real);
    translate(q, ip, real, FLOW_FORWARD);
    return CONN25_PACKET_ACCEPT;
}

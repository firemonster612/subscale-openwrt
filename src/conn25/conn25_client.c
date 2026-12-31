/* Own the client's magic and transit address assignments.
 * After feature/conn25/{client,addrAssignments,api}.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum {
    CONN25_TTL_MIN = 60,
    CONN25_TTL_MAX = 72 * 60 * 60,
    CONN25_ACTIVE_RECHECK = 24 * 60 * 60,
    CONN25_FLOW_GRACE_MS = 2 * 60 * 1000,
    CONN25_RECLAIM_BATCH = 10
};

struct conn25_assignment {
    uint64_t deadline, zero_flow_time, last_used;
    struct gotime expires;
    unsigned active_flows;
    struct netaddr dst, magic, transit;
    struct node_public connector;
    char app[CONN25_APP_NAME], domain[DNSMSG_NAME_MAX + 2];
};

static struct conn25_assignment conn25_assignments[CONN25_MAPPING_MAX];
static struct netaddr conn25_pool_last[CONN25_POOL_COUNT];
static size_t conn25_assignment_count;
static void (*conn25_routes_changed)(void);

void conn25_watch_transit_routes(void (*changed)(void))
{
    conn25_routes_changed = changed;
}

void conn25_transit_routes(conn25_transit_fn *add)
{
    if (!conn25_configured())
        return;
    static const struct node_public zero;
    for (size_t i = 0; i < conn25_assignment_count; i++) {
        const struct conn25_assignment *a = &conn25_assignments[i];
        if (!key_node_equal(&a->connector, &zero))
            add(&a->connector, &a->transit);
    }
}

void conn25_client_reconfig(const struct conn25_config *old, const struct conn25_config *cfg)
{
    for (unsigned i = 0; i < CONN25_POOL_COUNT; i++)
        if (!old || !old->app_count || !conn25_pool_same(&old->pools[i], &cfg->pools[i]))
            conn25_pool_last[i] = (struct netaddr){0};
}

void conn25_client_reset(void)
{
    conn25_assignment_count = 0;
    memset(conn25_pool_last, 0, sizeof conn25_pool_last);
}

static void set_expiry(struct conn25_assignment *a, unsigned seconds, uint64_t now)
{
    struct timespec wall = loop_wall_clock();
    a->expires = (struct gotime){.sec = wall.tv_sec + GO_UNIX_OFFSET + seconds,
                                 .nsec = (uint32_t)wall.tv_nsec,
                                 .present = 1};
    a->deadline = now + (uint64_t)seconds * 1000;
}

static void refresh(struct conn25_assignment *a, uint32_t ttl, uint64_t now)
{
    a->last_used = now;
    if (ttl < CONN25_TTL_MIN)
        ttl = CONN25_TTL_MIN;
    set_expiry(a, ttl > CONN25_TTL_MAX ? CONN25_TTL_MAX : ttl, now);
}

static void reclaim(uint64_t now)
{
    unsigned removed = 0;
    while (removed < CONN25_RECLAIM_BATCH) {
        size_t oldest = conn25_assignment_count;
        uint64_t deadline = now;
        for (size_t i = 0; i < conn25_assignment_count; i++)
            if (conn25_assignments[i].deadline < deadline) {
                deadline = conn25_assignments[i].deadline;
                oldest = i;
            }
        if (oldest == conn25_assignment_count)
            break;
        struct conn25_assignment *a = &conn25_assignments[oldest];
        if (a->active_flows ||
            (a->zero_flow_time && now - a->zero_flow_time <= CONN25_FLOW_GRACE_MS)) {
            set_expiry(a, CONN25_ACTIVE_RECHECK, now);
            continue;
        }
        conn25_assignments[oldest] = conn25_assignments[--conn25_assignment_count];
        removed++;
    }
    if (removed && conn25_routes_changed)
        conn25_routes_changed();
}

/* Our table is smaller than the reference's pools, so a full one gives up its least recently
 * used assignment without flows rather than fail every new name until one expires. */
static int evict_least_recent(void)
{
    size_t lru = conn25_assignment_count;
    for (size_t i = 0; i < conn25_assignment_count; i++) {
        const struct conn25_assignment *a = &conn25_assignments[i];
        if (!a->active_flows &&
            (lru == conn25_assignment_count || a->last_used < conn25_assignments[lru].last_used))
            lru = i;
    }
    if (lru == conn25_assignment_count)
        return 0;
    conn25_assignments[lru] = conn25_assignments[--conn25_assignment_count];
    if (conn25_routes_changed)
        conn25_routes_changed();
    return 1;
}

static struct conn25_assignment *assignment_for_transit(const struct netaddr *transit)
{
    for (size_t i = 0; i < conn25_assignment_count; i++)
        if (netaddr_ip_equal(transit, &conn25_assignments[i].transit))
            return &conn25_assignments[i];
    return NULL;
}

const struct netaddr *conn25_transit_for_magic(const struct netaddr *magic)
{
    for (size_t i = 0; i < conn25_assignment_count; i++)
        if (netaddr_ip_equal(magic, &conn25_assignments[i].magic))
            return &conn25_assignments[i].transit;
    return NULL;
}

void conn25_registration_done(const struct netaddr *transit, const struct netaddr *dst,
                              const char *app, const struct node_public *peer)
{
    struct conn25_assignment *a = assignment_for_transit(transit);
    if (a && netaddr_ip_equal(&a->dst, dst) && !strcmp(app, a->app) &&
        !key_node_equal(&a->connector, peer)) {
        a->connector = *peer;
        if (conn25_routes_changed)
            conn25_routes_changed();
    }
}

void conn25_resend(const struct node_public *peer, const struct netaddr *transit)
{
    const struct conn25_assignment *a =
        conn25_configured() ? assignment_for_transit(transit) : NULL;
    if (a && key_node_equal(&a->connector, peer))
        (void)conn25_send_assignment(a->app, &a->transit, &a->dst);
}

int conn25_source_allowed(const struct node_public *peer, const struct netaddr *source)
{
    const struct conn25_assignment *a = assignment_for_transit(source);
    static const struct node_public zero;
    return !a || key_node_equal(&a->connector, &zero) || key_node_equal(&a->connector, peer);
}

int conn25_allow_link_local(const struct netaddr *addr)
{
    return conn25_transit_destination(addr) ||
        (conn25_configured() && assignment_for_transit(addr));
}

void conn25_client_flow_open(const struct netaddr *transit)
{
    struct conn25_assignment *a = assignment_for_transit(transit);
    if (a)
        a->active_flows++;
}

void conn25_client_flow_close(const struct netaddr *transit)
{
    struct conn25_assignment *a = assignment_for_transit(transit);
    if (!a || !a->active_flows)
        return;
    if (!--a->active_flows)
        a->zero_flow_time = a->last_used = loop_now();
}

static int in_use(const struct netaddr *ip, enum conn25_pool_id id)
{
    for (size_t i = 0; i < conn25_assignment_count; i++) {
        const struct conn25_assignment *a = &conn25_assignments[i];
        if (netaddr_ip_equal(ip, id >= CONN25_V4_TRANSIT ? &a->transit : &a->magic))
            return 1;
    }
    return 0;
}

static struct netaddr available(enum conn25_pool_id id, int family)
{
    const struct conn25_pool *pool = &conn25_config()->pools[id];
    struct netaddr address = conn25_pool_last[id];
    for (size_t i = 0; i <= conn25_assignment_count; i++) {
        address = conn25_pool_next(pool, &address);
        if (address.family != family)
            break;
        if (!in_use(&address, id))
            return address;
    }
    return (struct netaddr){0};
}

int conn25_reserve(const char *app, const char *domain, const struct netaddr *dst, uint32_t ttl,
                   struct netaddr *magic)
{
    uint64_t now = loop_now();
    for (size_t i = 0; i < conn25_assignment_count; i++) {
        struct conn25_assignment *a = &conn25_assignments[i];
        if (!netaddr_ip_equal(dst, &a->dst) || strcmp(domain, a->domain) != 0)
            continue;
        refresh(a, ttl, now);
        *magic = a->magic;
        return 0;
    }
    reclaim(now);
    if (conn25_assignment_count == CONN25_MAPPING_MAX && !evict_least_recent())
        return -1;

    enum conn25_pool_id mid = dst->family == AF_INET ? CONN25_V4_MAGIC : CONN25_V6_MAGIC;
    enum conn25_pool_id tid = dst->family == AF_INET ? CONN25_V4_TRANSIT : CONN25_V6_TRANSIT;
    struct netaddr mip = available(mid, dst->family), tip = available(tid, dst->family);
    if (!mip.family || !tip.family)
        return -1;
    conn25_pool_last[mid] = mip;
    conn25_pool_last[tid] = tip;
    struct conn25_assignment *a = &conn25_assignments[conn25_assignment_count++];
    *a = (struct conn25_assignment){.dst = *dst, .magic = mip, .transit = tip};
    *magic = mip;
    fmt_copy(a->app, sizeof a->app, app);
    fmt_copy(a->domain, sizeof a->domain, domain);
    refresh(a, ttl, now);
    return conn25_send_assignment(app, &tip, dst);
}

/* Compare one domain label at a time from the root outwards. */
static int compare_domains(const char *a, const char *b)
{
    const char *i = a + strlen(a) - 1, *j = b + strlen(b) - 1;
    while (i > a && j > b) {
        const char *p = i, *q = j;
        while (p > a && p[-1] != '.')
            p--;
        while (q > b && q[-1] != '.')
            q--;
        size_t pn = (size_t)(i - p), qn = (size_t)(j - q);
        int order = memcmp(p, q, pn < qn ? pn : qn);
        if (order)
            return order;
        if (pn != qn)
            return pn < qn ? -1 : 1;
        i = p > a ? p - 1 : a;
        j = q > b ? q - 1 : b;
    }
    return (i > a) - (j > b);
}

static int compare_assignments(const struct conn25_assignment *a, const struct conn25_assignment *b)
{
    int order = strcmp(a->app, b->app);
    if (!order)
        order = compare_domains(a->domain, b->domain);
    return order ? order : conn25_addr_compare(&a->dst, &b->dst);
}

static void write_address(struct json_w *w, const struct conn25_assignment *a)
{
    char ip[NETADDR_TEXT_MAX], date[40];
    json_obj(w);
    json_key_u64(w, "activeFlowCount", a->active_flows);
    netaddr_format(&a->dst, ip, sizeof ip);
    json_key_str(w, "destinationIP", ip);
    netaddr_format(&a->magic, ip, sizeof ip);
    json_key_str(w, "magicIP", ip);
    netaddr_format(&a->transit, ip, sizeof ip);
    json_key_str(w, "transitIP", ip);
    gotime_format(date, sizeof date, &a->expires);
    json_key_str(w, "expiresAt", date);
    json_obj_end(w);
}

static void write_app(struct json_w *w, const struct conn25_assignment *const **at,
                      const struct conn25_assignment *const *end)
{
    const char *app = (**at)->app;
    json_obj(w);
    if (*app)
        json_key_str(w, "app", app);
    json_key(w, "domains");
    json_arr(w);
    while (*at != end && !strcmp((**at)->app, app)) {
        const char *domain = (**at)->domain;
        json_obj(w);
        json_key_str(w, "domain", domain);
        json_key(w, "addresses");
        json_arr(w);
        do {
            write_address(w, *(*at)++);
        } while (*at != end && !strcmp((**at)->app, app) && !strcmp((**at)->domain, domain));
        json_arr_end(w);
        json_obj_end(w);
    }
    json_arr_end(w);
    json_obj_end(w);
}

static void write_apps(struct json_w *w)
{
    const struct conn25_assignment *sorted[CONN25_MAPPING_MAX];
    size_t count = conn25_assignment_count;
    for (size_t i = 0; i < count; i++) {
        size_t at = i;
        while (at && compare_assignments(sorted[at - 1], &conn25_assignments[i]) > 0) {
            sorted[at] = sorted[at - 1];
            at--;
        }
        sorted[at] = &conn25_assignments[i];
    }
    json_key(w, "apps");
    json_arr(w);
    const struct conn25_assignment *const *at = sorted, *const *end = sorted + count;
    while (at != end)
        write_app(w, &at, end);
    json_arr_end(w);
}

void conn25_client_state(struct json_w *w)
{
    static const char *const keys[CONN25_POOL_COUNT][2] = {
        {"ipv4MagicIPsInUse", "ipv4MagicIPsCapacity"},
        {"ipv6MagicIPsInUse", "ipv6MagicIPsCapacity"},
        {"ipv4TransitIPsInUse", "ipv4TransitIPsCapacity"},
        {"ipv6TransitIPsInUse", "ipv6TransitIPsCapacity"},
    };
    const struct conn25_config *cfg = conn25_config();
    unsigned in_use[CONN25_POOL_COUNT] = {0};
    for (size_t i = 0; i < conn25_assignment_count; i++) {
        enum netaddr_slot slot = netaddr_slot(conn25_assignments[i].dst.family);
        in_use[CONN25_V4_MAGIC + slot]++;
        in_use[CONN25_V4_TRANSIT + slot]++;
    }
    unsigned have_stats = conn25_assignment_count != 0;
    for (unsigned i = 0; i < CONN25_POOL_COUNT; i++)
        have_stats |= cfg->pools[i].capacity != 0;
    if (!have_stats)
        return;
    json_key(w, "client");
    json_obj(w);
    if (conn25_assignment_count)
        write_apps(w);
    json_key(w, "ipPoolStats");
    json_obj(w);
    for (unsigned i = 0; i < CONN25_POOL_COUNT; i++) {
        json_key_u64(w, keys[i][0], in_use[i]);
        json_key_u64(w, keys[i][1], cfg->pools[i].capacity);
    }
    json_obj_end(w);
    json_obj_end(w);
}

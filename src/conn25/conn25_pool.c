/* Parse and count the union of conn25's closed IP ranges.
 * Behavior follows feature/conn25/ippool.go and netipx.IPSetBuilder.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

int conn25_addr_compare(const struct netaddr *a, const struct netaddr *b)
{
    if (a->family != b->family)
        return (int)a->family - b->family;
    return memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}

static int range_parse(struct conn25_range *r, const char *value, size_t n)
{
    char text[2 * NETADDR_TEXT_MAX];
    size_t decoded;
    if (json_value_string_n(value, n, text, sizeof text, &decoded) || decoded != strlen(text))
        return -1;
    char *end = strchr(text, '-');
    if (!end)
        return -1;
    *end++ = 0;
    return netaddr_parse(&r->first, text) || netaddr_parse(&r->last, end) ||
            r->first.family != r->last.family || conn25_addr_compare(&r->first, &r->last) > 0
        ? -1
        : 0;
}

static uint64_t range_size(const struct conn25_range *r)
{
    unsigned n = netaddr_ip_len(r->first.family);
    unsigned borrow = 0;
    uint64_t diff = 0;
    for (unsigned i = 0; i < n; i++) {
        unsigned b = (unsigned)r->last.ip[n - 1 - i] - r->first.ip[n - 1 - i] - borrow;
        borrow = b > 255;
        b &= 255;
        if (i < 8)
            diff |= (uint64_t)b << (8 * i);
        else if (b)
            return INT64_MAX;
    }
    return diff >= INT64_MAX ? INT64_MAX : diff + 1;
}

static struct netaddr increment(struct netaddr a)
{
    for (unsigned i = netaddr_ip_len(a.family); i; i--)
        if (++a.ip[i - 1])
            return a;
    return (struct netaddr){0};
}

/* Find the largest aligned prefix starting at first and ending within the range. */
static struct netprefix range_prefix(struct netaddr first, const struct netaddr *last,
                                     struct netaddr *end)
{
    struct netprefix p = prefix_host(&first);
    *end = first;
    while (p.bits) {
        unsigned bit = p.bits - 1, byte = bit / 8;
        uint8_t mask = (uint8_t)(128u >> (bit % 8));
        if (first.ip[byte] & mask)
            break;
        end->ip[byte] |= mask;
        if (conn25_addr_compare(end, last) > 0) {
            end->ip[byte] ^= mask;
            break;
        }
        p.bits--;
    }
    return p;
}

void conn25_magic_routes(conn25_route_fn *add, void *ctx)
{
    if (!conn25_configured())
        return;
    for (unsigned slot = NETADDR_V4; slot < NETADDR_SLOTS; slot++) {
        const struct conn25_pool *pool = &conn25_config()->pools[CONN25_V4_MAGIC + slot];
        for (size_t i = 0; i < pool->count; i++) {
            const struct conn25_range *r = &pool->ranges[i];
            struct netaddr next = r->first;
            while (next.family && conn25_addr_compare(&next, &r->last) <= 0) {
                struct netaddr end;
                struct netprefix p = range_prefix(next, &r->last, &end);
                add(ctx, &p);
                next = increment(end);
            }
        }
    }
}

static int ranges_touch(const struct conn25_range *a, const struct conn25_range *b)
{
    if (a->first.family != b->first.family)
        return 0;
    struct netaddr adjacent = increment(a->last);
    return conn25_addr_compare(&a->last, &b->first) >= 0 || netaddr_ip_equal(&adjacent, &b->first);
}

static void merge_ranges(struct conn25_pool *pool)
{
    struct conn25_range *ranges = pool->ranges;
    size_t count = 0;
    for (size_t i = 0; i < pool->count; i++) {
        struct conn25_range *prev = count ? &ranges[count - 1] : NULL;
        if (prev && ranges_touch(prev, &ranges[i])) {
            if (conn25_addr_compare(&prev->last, &ranges[i].last) < 0)
                prev->last = ranges[i].last;
        } else
            ranges[count++] = ranges[i];
    }
    pool->count = count;
    for (size_t i = 0; i < count; i++) {
        uint64_t n = range_size(&ranges[i]);
        if (n >= INT64_MAX - pool->capacity) {
            pool->capacity = INT64_MAX;
            return;
        }
        pool->capacity += n;
    }
}

int conn25_pool_parse(struct conn25_pool *pool, const char *list, size_t len)
{
    pool->count = 0;
    pool->capacity = 0;
    if (!list || json_value_is_null(list, len))
        return 0;
    if (*list != '[')
        return -1;
    size_t cursor = 0, n;
    const char *value;
    while ((value = json_value_item(list, len, &cursor, &n))) {
        struct conn25_range r;
        if (pool->count == CONN25_POOL_RANGES_MAX || range_parse(&r, value, n))
            return -1;
        size_t at = pool->count;
        while (at && conn25_addr_compare(&pool->ranges[at - 1].first, &r.first) > 0) {
            pool->ranges[at] = pool->ranges[at - 1];
            at--;
        }
        pool->ranges[at] = r;
        pool->count++;
    }
    merge_ranges(pool);
    return 0;
}

int conn25_pool_contains(const struct conn25_pool *pool, const struct netaddr *addr)
{
    for (size_t i = 0; i < pool->count; i++) {
        const struct conn25_range *r = &pool->ranges[i];
        if (addr->family == r->first.family && conn25_addr_compare(addr, &r->first) >= 0 &&
            conn25_addr_compare(addr, &r->last) <= 0)
            return 1;
    }
    return 0;
}

struct netaddr conn25_pool_next(const struct conn25_pool *pool, const struct netaddr *last)
{
    for (size_t i = 0; i < pool->count; i++) {
        const struct conn25_range *r = &pool->ranges[i];
        if (conn25_addr_compare(last, &r->first) < 0)
            return r->first;
        if (conn25_addr_compare(last, &r->last) < 0)
            return increment(*last);
    }
    return pool->count ? pool->ranges[0].first : (struct netaddr){0};
}

int conn25_pool_same(const struct conn25_pool *a, const struct conn25_pool *b)
{
    if (a->count != b->count)
        return 0;
    for (size_t i = 0; i < a->count; i++)
        if (!netaddr_ip_equal(&a->ranges[i].first, &b->ranges[i].first) ||
            !netaddr_ip_equal(&a->ranges[i].last, &b->ranges[i].last))
            return 0;
    return 1;
}

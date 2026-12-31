/* Learn A and AAAA records from PeerAPI DNS responses, reversing CNAME chains.
 * Follows Tailscale appc/observe.go. Copyright Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "ipn/ipn_appc.h"
#include "ipn/ipn_appc_internal.h"
#include <sodium/crypto_shorthash.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    /* Two non-root names in a CNAME take at least 14 wire bytes with the
     * record header. At most 9360 names fit in a 65535-byte message. */
    APPC_NAME_SLOTS = 16384,
    APPC_RR_MIN = 11 /* Root owner and the 10-byte resource record header. */
};
struct appc_name {
    uint16_t offset, alias, walked;
    uint16_t routed; /* 0 pending, 1 unmatched, otherwise domain index + 2 */
};
struct appc_answer {
    const uint8_t *msg;
    size_t len, start;
    unsigned mask;
};
static struct appc_name appc_names[APPC_NAME_SLOTS];
static uint8_t appc_hash_key[crypto_shorthash_KEYBYTES];

static struct appc_name *name_entry(const struct appc_answer *a, char *name, size_t offset)
{
    ascii_lower_in_place(name);
    uint8_t hash[crypto_shorthash_BYTES];
    crypto_shorthash(hash, (const uint8_t *)name, strlen(name), appc_hash_key);
    unsigned slot = be16(hash);
    for (;;) {
        struct appc_name *entry = &appc_names[slot++ & a->mask];
        if (!entry->offset || entry->offset == offset) {
            entry->offset = (uint16_t)offset;
            return entry;
        }
        char other[DNSMSG_NAME_MAX + 1];
        size_t pos = entry->offset;
        if (!dnsmsg_name(a->msg, a->len, &pos, other) && dnsmsg_name_equal(name, other))
            return entry;
    }
}

static int address_record(const struct dnsmsg_record *rr)
{
    return rr->type == DNSMSG_TYPE_A || rr->type == DNSMSG_TYPE_AAAA;
}

static int read_answer(struct appc_answer *a)
{
    if (a->len > UINT16_MAX || dnsmsg_skip_questions(a->msg, a->len, &a->start))
        return -1;
    size_t pos = a->start;
    unsigned answers = be16(a->msg + 6);
    unsigned records = answers + be16(a->msg + 8) + be16(a->msg + 10);
    if (records > (a->len - pos) / APPC_RR_MIN)
        return -1;
    unsigned slots = 1;
    while (slots < 4 * answers && slots < APPC_NAME_SLOTS)
        slots *= 2;
    a->mask = slots - 1;
    memset(appc_names, 0, slots * sizeof *appc_names);
    static int keyed;
    if (!keyed) {
        random_bytes(appc_hash_key, sizeof appc_hash_key);
        keyed = 1;
    }
    for (unsigned i = 0; i < records; i++) {
        char name[DNSMSG_NAME_MAX + 1];
        struct dnsmsg_record rr;
        size_t owner = pos;
        if (dnsmsg_record(a->msg, a->len, &pos, name, &rr))
            return -1;
        if (rr.class != DNSMSG_CLASS_INET)
            continue;
        if (rr.type == DNSMSG_TYPE_CNAME) {
            struct appc_name *alias = i < answers && *name ? name_entry(a, name, owner) : NULL;
            size_t end = rr.data;
            if (dnsmsg_name(a->msg, a->len, &end, name) || end != pos)
                return -1;
            if (alias && *name)
                name_entry(a, name, rr.data)->alias = (uint16_t)(alias - appc_names + 1);
        } else if (address_record(&rr) && rr.len != (rr.type == DNSMSG_TYPE_A ? 4u : 16u))
            return -1;
    }
    return pos == a->len ? 0 : -1;
}

static int route_domain(struct appc_config *cfg, const struct appc_answer *a,
                        struct appc_name *entry, char *name)
{
    uint16_t owner = entry->offset;
    for (;;) {
        int i = ipn_appc_domain_find(cfg, name);
        if (i >= 0)
            return i;
        if (ipn_appc_wildcard_matches(cfg, name))
            i = ipn_appc_domain_add(cfg, name);
        if (!entry->alias || entry->walked == owner)
            return i;
        entry->walked = owner;
        entry = &appc_names[entry->alias - 1];
        size_t pos = entry->offset;
        if (dnsmsg_name(a->msg, a->len, &pos, name))
            return -1;
        ascii_lower_in_place(name);
    }
}

static int covered(const struct appc_config *cfg, const struct netaddr *ip)
{
    for (size_t i = 0; i < cfg->nroutes; i++)
        if (prefix_contains(&cfg->routes[i], ip))
            return 1;
    return 0;
}

void ipn_appc_observe(const uint8_t *msg, size_t len)
{
    struct appc_routes *routes = ipn_appc_active_routes();
    struct appc_answer answer = {.msg = msg, .len = len};
    if (!routes || read_answer(&answer))
        return;

    size_t pos = answer.start;
    for (unsigned i = 0; i < be16(msg + 6); i++) {
        char name[DNSMSG_NAME_MAX + 1];
        struct dnsmsg_record rr;
        uint16_t owner = (uint16_t)pos;
        if (dnsmsg_record(msg, len, &pos, name, &rr))
            break;
        if (!*name || rr.class != DNSMSG_CLASS_INET || !address_record(&rr))
            continue;
        struct appc_name *entry = name_entry(&answer, name, owner);
        if (!entry->routed)
            entry->routed = (uint16_t)(route_domain(&routes->config, &answer, entry, name) + 2);
        int domain = entry->routed - 2;
        if (domain < 0)
            continue;
        struct netaddr ip = {.family = rr.type == DNSMSG_TYPE_A ? AF_INET : AF_INET6};
        memcpy(ip.ip, msg + rr.data, rr.len);
        struct netprefix host = prefix_host(&ip);
        ipn_appc_learn_address(routes, (uint16_t)domain, &host, covered(&routes->config, &ip));
    }
    ipn_appc_learned_changed();
}

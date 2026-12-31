/* Rewrite DNS for connected app domains while preserving the original question.
 * After feature/conn25/{conn25,client}.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "conn25/conn25.h"
#include "conn25/conn25_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    CONN25_DNS_MAX = UINT16_MAX,
    CONN25_DNS_RECORDS = 64,
    CONN25_DNS_RR = 10,
    CONN25_DNS_POINTER = 0xc000,
    CONN25_SVC_IPV4HINT = 4,
    CONN25_SVC_IPV6HINT = 6
};

struct conn25_dns_answer {
    struct netaddr dst;
    uint32_t ttl;
};
struct conn25_cname {
    uint16_t owner, target;
};
struct conn25_dns_reply {
    const uint8_t *wire;
    size_t len, first, used;
    unsigned type, count;
    char question[DNSMSG_NAME_MAX + 1], domain[DNSMSG_NAME_MAX + 2];
};

static uint8_t conn25_answer[CONN25_DNS_MAX];

static size_t put_name(uint8_t *out, const char *name)
{
    size_t used = 0;
    while (*name && *name != '.') {
        size_t label = strcspn(name, ".");
        out[used++] = (uint8_t)label;
        memcpy(out + used, name, label);
        used += label;
        name += label + (name[label] == '.');
    }
    out[used++] = 0;
    return used;
}

static int follows_cname(const struct conn25_dns_reply *r, const struct conn25_cname *chain,
                         unsigned count, const char *owner)
{
    char name[DNSMSG_NAME_MAX + 1];
    memcpy(name, r->question, strlen(r->question) + 1);
    for (unsigned hop = 0; hop <= count; hop++) {
        if (dnsmsg_name_equal(name, owner))
            return 1;
        size_t target = 0;
        for (unsigned i = count; i; i--) {
            size_t pos = chain[i - 1].owner;
            char key[DNSMSG_NAME_MAX + 1];
            if (!dnsmsg_name(r->wire, r->len, &pos, key) && dnsmsg_name_equal(key, name)) {
                target = chain[i - 1].target;
                break;
            }
        }
        if (!target || dnsmsg_name(r->wire, r->len, &target, name))
            break;
    }
    return 0;
}

static int collect_addresses(const struct conn25_dns_reply *r, struct conn25_dns_answer *addresses)
{
    if (r->count > CONN25_DNS_RECORDS)
        return -1;
    struct conn25_cname chain[CONN25_DNS_RECORDS];
    unsigned names = 0, count = 0;
    size_t at = r->first;
    for (unsigned i = 0; i < r->count; i++) {
        struct dnsmsg_record rr;
        char owner[DNSMSG_NAME_MAX + 1];
        size_t start = at;
        if (dnsmsg_record(r->wire, r->len, &at, owner, &rr))
            return -1;
        if (rr.class != DNSMSG_CLASS_INET)
            continue;
        if (rr.type == DNSMSG_TYPE_CNAME) {
            char target[DNSMSG_NAME_MAX + 1];
            size_t pos = rr.data;
            if (dnsmsg_name(r->wire, r->len, &pos, target) || pos != at)
                return -1;
            chain[names++] =
                (struct conn25_cname){.owner = (uint16_t)start, .target = (uint16_t)rr.data};
        } else if (rr.type == r->type && follows_cname(r, chain, names, owner)) {
            struct netaddr dst = {.family = rr.type == DNSMSG_TYPE_A ? AF_INET : AF_INET6};
            if (rr.len != netaddr_ip_len(dst.family))
                return -1;
            memcpy(dst.ip, r->wire + rr.data, rr.len);
            netaddr_unmap(&dst);
            if (rr.type != DNSMSG_TYPE_AAAA || dst.family == AF_INET6)
                addresses[count++] = (struct conn25_dns_answer){dst, rr.ttl};
        }
    }
    return (int)count;
}

static uint8_t *record_header(struct conn25_dns_reply *r, const struct dnsmsg_record *rr,
                              const char *owner, size_t *pointer)
{
    if (CONN25_DNS_MAX - r->used < DNSMSG_NAME_MAX + 2 + CONN25_DNS_RR)
        return NULL;
    uint8_t *out = conn25_answer + r->used;
    if (*pointer) {
        put_be16(out, (uint16_t)(CONN25_DNS_POINTER | *pointer));
        out += 2;
    } else {
        if (r->used < (CONN25_DNS_POINTER ^ UINT16_MAX) + 1u)
            *pointer = r->used;
        out += put_name(out, owner);
    }
    put_be16(out, (uint16_t)rr->type);
    put_be16(out + 2, (uint16_t)rr->class);
    put_be32(out + 4, rr->ttl);
    r->used = (size_t)(out - conn25_answer) + CONN25_DNS_RR;
    return out + 8;
}

static int write_addresses(struct conn25_dns_reply *r, const char *app)
{
    struct conn25_dns_answer addresses[CONN25_DNS_RECORDS];
    int n = collect_addresses(r, addresses);
    if (n < 0)
        return -1;
    size_t pointer = !strncmp(r->domain, r->question, strlen(r->question)) ? DNSMSG_HEADER : 0;
    for (int i = 0; i < n; i++) {
        struct netaddr magic;
        if (conn25_reserve(app, r->domain, &addresses[i].dst, addresses[i].ttl, &magic))
            return -1;
        struct dnsmsg_record rr = {
            .type = r->type, .class = DNSMSG_CLASS_INET, .ttl = addresses[i].ttl};
        uint8_t *len = record_header(r, &rr, r->domain, &pointer);
        if (!len || CONN25_DNS_MAX - r->used < netaddr_ip_len(magic.family))
            return -1;
        unsigned bytes = netaddr_ip_len(magic.family);
        put_be16(len, (uint16_t)bytes);
        memcpy(conn25_answer + r->used, magic.ip, bytes);
        r->used += bytes;
    }
    return n;
}

static int write_svcparams(struct conn25_dns_reply *r, size_t pos, size_t end)
{
    while (pos < end) {
        if (end - pos < 4)
            return -1;
        unsigned key = be16(r->wire + pos);
        size_t n = 4u + be16(r->wire + pos + 2);
        if (n > end - pos)
            return -1;
        if (key != CONN25_SVC_IPV4HINT && key != CONN25_SVC_IPV6HINT) {
            if (n > CONN25_DNS_MAX - r->used)
                return -1;
            memcpy(conn25_answer + r->used, r->wire + pos, n);
            r->used += n;
        }
        pos += n;
    }
    return 0;
}

static int write_https_record(struct conn25_dns_reply *r, const struct dnsmsg_record *rr,
                              const char *owner, size_t end)
{
    size_t pos = rr->data + 2;
    char target[DNSMSG_NAME_MAX + 1];
    if (rr->len < 3 || dnsmsg_name(r->wire, r->len, &pos, target) || pos > end)
        return -1;
    size_t pointer = !strcmp(r->question, owner) ? DNSMSG_HEADER : 0;
    uint8_t *len = record_header(r, rr, owner, &pointer);
    if (!len || CONN25_DNS_MAX - r->used < DNSMSG_NAME_MAX + 4)
        return -1;
    size_t start = r->used;
    memcpy(conn25_answer + r->used, r->wire + rr->data, 2);
    r->used += 2;
    r->used += put_name(conn25_answer + r->used, target);
    if (write_svcparams(r, pos, end))
        return -1;
    put_be16(len, (uint16_t)(r->used - start));
    return 0;
}

static int write_https(struct conn25_dns_reply *r)
{
    int answers = 0;
    size_t pos = r->first;
    for (unsigned i = 0; i < r->count; i++) {
        struct dnsmsg_record rr;
        char owner[DNSMSG_NAME_MAX + 1];
        if (dnsmsg_record(r->wire, r->len, &pos, owner, &rr))
            return -1;
        if (rr.type == DNSMSG_TYPE_HTTPS) {
            if (write_https_record(r, &rr, owner, pos))
                return -1;
            answers++;
        }
    }
    return answers;
}

const uint8_t *conn25_dns_rewrite(const uint8_t *wire, size_t *len)
{
    if (*len < DNSMSG_HEADER || *len > CONN25_DNS_MAX || !conn25_configured() ||
        be16(wire + 4) != 1)
        return wire;
    struct conn25_dns_reply r = {
        .wire = wire, .len = *len, .first = DNSMSG_HEADER, .count = be16(wire + 6)};
    if (dnsmsg_name(wire, *len, &r.first, r.question) || *len - r.first < 4 ||
        be16(wire + r.first + 2) != DNSMSG_CLASS_INET)
        return wire;
    size_t n = strlen(r.question);
    memcpy(r.domain, r.question, n);
    r.domain[n] = '.';
    r.domain[n + 1] = 0;
    ascii_lower_in_place(r.domain);
    const char *app = conn25_client_app(r.domain);
    if (!app)
        return wire;

    r.type = be16(wire + r.first);
    memcpy(conn25_answer, wire, DNSMSG_HEADER);
    memset(conn25_answer + 6, 0, 6);
    r.used = DNSMSG_HEADER + put_name(conn25_answer + DNSMSG_HEADER, r.question);
    memcpy(conn25_answer + r.used, wire + r.first, 4);
    r.used += 4;
    r.first += 4;
    size_t question_end = r.used;
    int answers = 0;
    if (r.type == DNSMSG_TYPE_A || r.type == DNSMSG_TYPE_AAAA)
        answers = write_addresses(&r, app);
    else if (r.type == DNSMSG_TYPE_HTTPS)
        answers = write_https(&r);
    unsigned flags = be16(wire + 2) & ~(unsigned)DNSMSG_FLAG_Z;
    if (answers < 0) {
        r.used = question_end;
        flags = (flags & ~(unsigned)DNSMSG_FLAG_RCODE) | DNSMSG_FLAG_QR | DNSMSG_FLAG_AA |
            DNSMSG_RCODE_SERVER_FAILURE;
        answers = 0;
    }
    put_be16(conn25_answer + 2, (uint16_t)flags);
    put_be16(conn25_answer + 6, (uint16_t)answers);
    *len = r.used;
    return conn25_answer;
}

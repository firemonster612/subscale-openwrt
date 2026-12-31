/* DNS wire format: name decoding, shared by the async resolver and MagicDNS, and the
 * resolver's A/AAAA queries and answers. */
#include "base/dnsmsg.h"
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/resolve_result.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Every label of a maximal name can be reached through its own pointer; more
 * pointers than that can only be a loop. Like Go's dnsmessage, pointers may point
 * anywhere in the message; the bound, not the direction, ends loops. */
enum {
    MAX_POINTERS = 128
};

int dnsmsg_name(const uint8_t *msg, size_t size, size_t *offset, char out[DNSMSG_NAME_MAX + 1])
{
    size_t pos = *offset, end = 0, n = 0;
    unsigned jumps = 0;
    for (;;) {
        if (pos >= size)
            return -1;
        unsigned len = msg[pos++];
        if ((len & 0xc0) == 0xc0) {
            if (pos >= size)
                return -1;
            size_t ptr = (size_t)(len & 0x3f) << 8 | msg[pos++];
            if (++jumps > MAX_POINTERS)
                return -1;
            if (!end)
                end = pos;
            pos = ptr;
            continue;
        }
        if (len > DNSMSG_LABEL_MAX || len > size - pos)
            return -1;
        if (!len)
            break;
        if (n + (n != 0) + len > DNSMSG_NAME_MAX)
            return -1;
        if (n)
            out[n++] = '.';
        for (unsigned i = 0; i < len; i++) {
            char c = (char)msg[pos++];
            if (!c || c == '.')
                return -1;
            out[n++] = c;
        }
    }
    out[n] = 0;
    *offset = end ? end : pos;
    return 0;
}

int dnsmsg_name_equal(const char *a, const char *b)
{
    while (*a && ascii_to_lower(*a) == ascii_to_lower(*b)) {
        a++;
        b++;
    }
    if (*a == '.' && !a[1])
        a++;
    if (*b == '.' && !b[1])
        b++;
    return *a == *b;
}

int dnsmsg_fqdn_error(char *out, size_t cap, const char *name)
{
    if (*name == '.')
        name++;
    size_t n = strlen(name);
    size_t labels = n - (n && name[n - 1] == '.');
    char quoted[DNSMSG_NAME_MAX * 4 + 8];
    if (labels > DNSMSG_NAME_MAX) {
        flag_quote_bytes(quoted, sizeof quoted, name, labels);
        fmt(out, cap, "%s is too long to be a DNS name", quoted);
        return 1;
    }
    size_t i = 0;
    for (; i < labels; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c <= ' ' || c == 127) {
            char ch[8];
            flag_quote_bytes(ch, sizeof ch, name + i, 1);
            ch[0] = ch[strlen(ch) - 1] = '\'';
            flag_quote(quoted, sizeof quoted, name);
            fmt(out, cap, "%s contains invalid character %s", quoted, ch);
            return 1;
        }
    }
    for (size_t start = 0, end = 0; end < labels; end++) {
        if (name[end] != '.')
            continue;
        if (end == start || end - start > DNSMSG_LABEL_MAX) {
            flag_quote_bytes(quoted, sizeof quoted, name + start, end - start);
            fmt(out, cap, "%s is not a valid DNS label", quoted);
            return 1;
        }
        start = end + 1;
    }
    return 0;
}

int dnsmsg_skip_questions(const uint8_t *msg, size_t size, size_t *pos)
{
    char name[DNSMSG_NAME_MAX + 1];
    if (size < DNSMSG_HEADER)
        return -1;
    *pos = DNSMSG_HEADER;
    for (unsigned i = 0; i < be16(msg + 4); i++) {
        if (dnsmsg_name(msg, size, pos, name) || size - *pos < 4)
            return -1;
        *pos += 4;
    }
    return 0;
}
int dnsmsg_record(const uint8_t *msg, size_t size, size_t *pos, char owner[DNSMSG_NAME_MAX + 1],
                  struct dnsmsg_record *rr)
{
    if (dnsmsg_name(msg, size, pos, owner) || size - *pos < 10)
        return -1;
    const uint8_t *p = msg + *pos;
    *rr = (struct dnsmsg_record){.type = be16(p),
                                 .class = be16(p + 2),
                                 .ttl = be32(p + 4),
                                 .data = *pos + 10,
                                 .len = be16(p + 8)};
    if (rr->len > size - rr->data)
        return -1;
    *pos = rr->data + rr->len;
    return 0;
}

/* A name's length without its one optional trailing dot, the part DNSMSG_NAME_MAX bounds. */
static size_t name_len(const char *name)
{
    size_t n = strlen(name);
    return n - (n && name[n - 1] == '.');
}

size_t dnsmsg_query(uint8_t out[DNSMSG_QUERY_MAX], uint16_t id, const char *name, unsigned type)
{
    memset(out, 0, DNSMSG_HEADER);
    put_be16(out, id);
    put_be16(out + 2, DNSMSG_FLAG_RD);
    out[5] = 1; /* one question */
    size_t n = DNSMSG_HEADER;
    if (name_len(name) > DNSMSG_NAME_MAX)
        return 0;
    const char *label = name;
    while (*label) {
        const char *end = strchr(label, '.');
        size_t count = end ? (size_t)(end - label) : strlen(label);
        if (!count || count > DNSMSG_LABEL_MAX)
            return 0;
        out[n++] = (uint8_t)count;
        memcpy(out + n, label, count);
        n += count;
        label += count;
        if (*label)
            label++;
    }
    out[n++] = 0;
    put_be16(out + n, (uint16_t)type);
    put_be16(out + n + 2, DNSMSG_CLASS_INET);
    return n + 4;
}

int dnsmsg_answer(const uint8_t *msg, size_t size, size_t cap, const struct dnsmsg_question *q,
                  struct resolve_result *r)
{
    int oversized = size > cap;
    if (oversized)
        size = cap;
    if (size < DNSMSG_HEADER || be16(msg) != q->id)
        return -1;
    size_t pos = DNSMSG_HEADER;
    char owner[DNSMSG_NAME_MAX + 1], target[DNSMSG_NAME_MAX + 1];
    if (be16(msg + 4) != 1 || dnsmsg_name(msg, size, &pos, owner) || pos + 4 > size)
        return -1;
    if (!dnsmsg_name_equal(owner, q->name) || be16(msg + pos) != q->type ||
        be16(msg + pos + 2) != DNSMSG_CLASS_INET)
        return -1;
    unsigned flags = be16(msg + 2);
    if (!(flags & DNSMSG_FLAG_QR) || (flags & DNSMSG_FLAG_OPCODE))
        return EPROTO;
    if (oversized || (flags & DNSMSG_FLAG_TC))
        return EMSGSIZE;
    unsigned code = flags & DNSMSG_FLAG_RCODE;
    unsigned answers = be16(msg + 6);
    unsigned records = answers + be16(msg + 8) + be16(msg + 10);
    size_t start = pos + 4, len = name_len(q->name);
    if (len > DNSMSG_NAME_MAX)
        return EPROTO;
    memcpy(target, q->name, len);
    target[len] = 0;
    /* Rescan so answer order is irrelevant, without storing a record table. */
    for (unsigned hop = 0; hop < 16; hop++) {
        pos = start;
        int changed = 0;
        unsigned count = hop ? answers : records;
        for (unsigned i = 0; i < count; i++) {
            struct dnsmsg_record rr;
            if (dnsmsg_record(msg, size, &pos, owner, &rr))
                return EPROTO;
            if (code || i >= answers || rr.class != DNSMSG_CLASS_INET ||
                !dnsmsg_name_equal(owner, target))
                continue;
            if (rr.type == DNSMSG_TYPE_CNAME) {
                size_t end = rr.data;
                if (dnsmsg_name(msg, size, &end, target) || end != pos)
                    return EPROTO;
                changed = 1;
            } else if (rr.type == q->type) {
                struct netaddr a = {.family = rr.type == DNSMSG_TYPE_A ? AF_INET : AF_INET6};
                unsigned bytes = netaddr_ip_len(a.family);
                if (rr.len != bytes)
                    return EPROTO;
                memcpy(a.ip, msg + rr.data, bytes);
                resolve_result_add(r, &a);
            }
        }
        if (!changed) {
            if (code == DNSMSG_RCODE_NAME_ERROR)
                return ENOENT;
            return code ? EAGAIN : 0;
        }
    }
    return EPROTO;
}

/* Record type names, after ipn/localapi/localapi.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
static const struct {
    unsigned number;
    const char *name;
} type_names[] = {
    {DNSMSG_TYPE_A, "A"},         {DNSMSG_TYPE_NS, "NS"},       {DNSMSG_TYPE_CNAME, "CNAME"},
    {DNSMSG_TYPE_SOA, "SOA"},     {DNSMSG_TYPE_WKS, "WKS"},     {DNSMSG_TYPE_PTR, "PTR"},
    {DNSMSG_TYPE_HINFO, "HINFO"}, {DNSMSG_TYPE_MINFO, "MINFO"}, {DNSMSG_TYPE_MX, "MX"},
    {DNSMSG_TYPE_TXT, "TXT"},     {DNSMSG_TYPE_AAAA, "AAAA"},   {DNSMSG_TYPE_SRV, "SRV"},
    {DNSMSG_TYPE_OPT, "OPT"},     {DNSMSG_TYPE_ALL, "ALL"}};
const char *dnsmsg_type_name(unsigned type)
{
    for (size_t i = 0; i < sizeof type_names / sizeof type_names[0]; i++)
        if (type_names[i].number == type)
            return type_names[i].name;
    return NULL;
}
unsigned dnsmsg_type_parse(const char *name)
{
    for (size_t i = 0; i < sizeof type_names / sizeof type_names[0]; i++)
        if (!strcmp(type_names[i].name, name))
            return type_names[i].number;
    return 0;
}

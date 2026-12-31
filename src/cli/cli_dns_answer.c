/* Decode DNS resource records for the diagnostic CLI, after dnsmessage and cli/dns-query.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/netaddr.h"
#include "cli/cli_dns.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    GO_DNS_NAME_MAX = (DNSMSG_NAME_MAX + 1) * 4 + 1
};

/* dnsmessage.Name.String: the name with its trailing dot. */
static void add_dot(char out[256])
{
    size_t len = strlen(out);
    out[len] = '.';
    out[len + 1] = 0;
}
static int name(const uint8_t *p, size_t n, size_t *pos, char out[256])
{
    if (dnsmsg_name(p, n, pos, out))
        return -1;
    add_dot(out);
    return 0;
}
/* One record's data: p[pos, end) inside a message of n bytes. */
struct rdata {
    const uint8_t *p;
    size_t n, pos, end;
};
/* Each body_* writes one kind of record's Body text: 0, or -1 when the data is short. */
static int body_addr(const struct rdata *d, unsigned type, char out[CLI_DNS_RECORD_MAX])
{
    struct netaddr ip = {.family = type == DNSMSG_TYPE_A ? AF_INET : AF_INET6};
    size_t bytes = netaddr_ip_len(ip.family);
    if (d->end - d->pos < bytes)
        return -1;
    memcpy(ip.ip, d->p + d->pos, bytes);
    (void)netaddr_format(&ip, out, CLI_DNS_RECORD_MAX);
    return 0;
}
static int body_name(const struct rdata *d, char out[CLI_DNS_RECORD_MAX])
{
    size_t pos = d->pos;
    return name(d->p, d->n, &pos, out);
}
static int body_mx_srv(const struct rdata *d, unsigned type, char out[CLI_DNS_RECORD_MAX])
{
    const uint8_t *p = d->p;
    size_t pos = d->pos, offset = type == DNSMSG_TYPE_MX ? 2 : 6;
    if (d->end - pos < offset)
        return -1;
    size_t target = pos + offset;
    char text[256];
    if (name(p, d->n, &target, text))
        return -1;
    if (type == DNSMSG_TYPE_MX)
        fmt(out, CLI_DNS_RECORD_MAX, "%s (Priority=%u)", text, be16(p + pos));
    else
        fmt(out, CLI_DNS_RECORD_MAX, "Target=%s, Port=%u, Priority=%u, Weight=%u", text,
            be16(p + pos + 4), be16(p + pos), be16(p + pos + 2));
    return 0;
}
static const char *short_txt(char out[CLI_DNS_RECORD_MAX], const char *length)
{
    fmt(out, CLI_DNS_RECORD_MAX,
        "unpacking Answer: TXT record: text: insufficient data for %s length type", length);
    return out;
}

static const char bad_resource_length[] = "insufficient data for resource body length";

static const char *body_txt(const struct rdata *d, char out[CLI_DNS_RECORD_MAX])
{
    const size_t cap = CLI_DNS_RECORD_MAX;
    size_t used = 0, pos = d->pos;
    out[used++] = '[';
    while (pos < d->end) {
        if (pos >= d->n)
            return short_txt(out, "base");
        size_t size = d->p[pos++];
        if (size > d->n - pos)
            return short_txt(out, "calculated");
        if (size > d->end - pos || cap - used < size * 4 + 4)
            return bad_resource_length;
        if (used > 1)
            out[used++] = ' ';
        used += flag_quote_bytes(out + used, cap - used, d->p + pos, size);
        pos += size;
    }
    out[used++] = ']';
    out[used] = 0;
    return NULL;
}

/* dnsmessage.Name.GoString escapes every byte besides alphanumerics, dot, dash and space. */
static void go_name(char out[GO_DNS_NAME_MAX], const char *name)
{
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        unsigned c = *p;
        if (ascii_is_alnum((int)c) || c == '.' || c == '-' || c == ' ') {
            *out++ = (char)c;
            continue;
        }
        *out++ = '\\';
        *out++ = 'x';
        *out++ = hex_lower[c >> 4];
        *out++ = hex_lower[c & 15];
    }
    *out = 0;
}

static int body_soa(const struct rdata *d, char out[CLI_DNS_RECORD_MAX])
{
    const uint8_t *p = d->p;
    size_t pos = d->pos;
    char ns[256], mbox[256];
    if (name(p, d->n, &pos, ns) || name(p, d->n, &pos, mbox) || pos > d->end || d->end - pos < 20)
        return -1;
    char go_ns[GO_DNS_NAME_MAX], go_mbox[GO_DNS_NAME_MAX];
    go_name(go_ns, ns);
    go_name(go_mbox, mbox);
    fmt(out, CLI_DNS_RECORD_MAX,
        "dnsmessage.SOAResource{NS: dnsmessage.MustNewName(\"%s\"), MBox: "
        "dnsmessage.MustNewName(\"%s\"), Serial: %u, Refresh: %u, Retry: %u, Expire: %u, "
        "MinTTL: %u}",
        go_ns, go_mbox, be32(p + pos), be32(p + pos + 4), be32(p + pos + 8), be32(p + pos + 12),
        be32(p + pos + 16));
    return 0;
}
static const char *record_type_name(unsigned type)
{
    switch (type) {
    case DNSMSG_TYPE_AXFR:
        return "AXFR";
    case DNSMSG_TYPE_SVCB:
        return "SVCB";
    case DNSMSG_TYPE_HTTPS:
        return "HTTPS";
    default:
        return dnsmsg_type_name(type);
    }
}

/* Each wire byte contributes at most ", 255". */
static size_t byte_slice(char *out, size_t cap, const uint8_t *p, size_t n)
{
    size_t used = 0;
    for (size_t i = 0; i < n && used < cap; i++)
        used += fmt(out + used, cap - used, "%s%u", i ? ", " : "", p[i]);
    return used;
}

static int body_raw(const struct rdata *d, unsigned type, char out[CLI_DNS_RECORD_MAX])
{
    const size_t cap = CLI_DNS_RECORD_MAX;
    const char *tn = record_type_name(type);
    size_t used = tn
        ? fmt(out, cap, "dnsmessage.UnknownResource{Type: dnsmessage.Type%s, Data: []byte{", tn)
        : fmt(out, cap, "dnsmessage.UnknownResource{Type: %u, Data: []byte{", type);
    used += byte_slice(out + used, cap - used, d->p + d->pos, d->end - d->pos);
    return used >= cap || fmt(out + used, cap - used, "}}") >= cap - used ? -1 : 0;
}

static size_t svc_parameter(char *out, size_t cap, unsigned key)
{
    static const char *const names[] = {
        "Mandatory", "ALPN",     "NoDefaultALPN", "Port",  "IPv4Hint",
        "ECH",       "IPv6Hint", "DOHPath",       "OHTTP", "TLSSupportedGroups"};
    return key < sizeof names / sizeof names[0]
        ? fmt(out, cap, "dnsmessage.SVCParam{Key: dnsmessage.SVCParam%s, Value: []byte{",
              names[key])
        : fmt(out, cap, "dnsmessage.SVCParam{Key: %u, Value: []byte{", key);
}

static int body_parameters(const struct rdata *d, unsigned type, char out[CLI_DNS_RECORD_MAX])
{
    const size_t cap = CLI_DNS_RECORD_MAX;
    size_t pos = d->pos, used;
    if (type == DNSMSG_TYPE_OPT) {
        used = fmt(out, cap, "dnsmessage.OPTResource{Options: []dnsmessage.Option{");
    } else {
        char target[256], go_target[GO_DNS_NAME_MAX];
        pos += 2;
        if (pos >= d->end || name(d->p, d->n, &pos, target) || pos > d->end)
            return -1;
        go_name(go_target, target);
        used = fmt(out, cap,
                   "%sdnsmessage.SVCBResource{Priority: %u, Target: "
                   "dnsmessage.MustNewName(\"%s\"), Params: []dnsmessage.SVCParam{",
                   type == DNSMSG_TYPE_HTTPS ? "dnsmessage.HTTPSResource{SVCBResource: " : "",
                   be16(d->p + d->pos), go_target);
    }
    for (size_t first = pos; pos < d->end;) {
        if (d->end - pos < 4 || cap - used < 128)
            return -1;
        unsigned key = be16(d->p + pos), len = be16(d->p + pos + 2);
        if (pos != first)
            used += fmt_copy(out + used, cap - used, ", ");
        pos += 4;
        if (len > d->end - pos)
            return -1;
        used += type == DNSMSG_TYPE_OPT
            ? fmt(out + used, cap - used, "dnsmessage.Option{Code: %u, Data: []byte{", key)
            : svc_parameter(out + used, cap - used, key);
        used += byte_slice(out + used, cap - used, d->p + pos, len);
        if (used > cap - 3)
            return -1;
        used += fmt_copy(out + used, cap - used, "}}");
        pos += len;
    }
    return fmt(out + used, cap - used, type == DNSMSG_TYPE_HTTPS ? "}}}" : "}}") >= cap - used ? -1
                                                                                               : 0;
}

static int body(const struct rdata *d, unsigned type, char out[CLI_DNS_RECORD_MAX])
{
    switch (type) {
    case DNSMSG_TYPE_A:
    case DNSMSG_TYPE_AAAA:
        return body_addr(d, type, out);
    case DNSMSG_TYPE_NS:
    case DNSMSG_TYPE_CNAME:
    case DNSMSG_TYPE_PTR:
        return body_name(d, out);
    case DNSMSG_TYPE_MX:
    case DNSMSG_TYPE_SRV:
        return body_mx_srv(d, type, out);
    case DNSMSG_TYPE_SOA:
        return body_soa(d, out);
    case DNSMSG_TYPE_OPT:
    case DNSMSG_TYPE_SVCB:
    case DNSMSG_TYPE_HTTPS:
        return body_parameters(d, type, out);
    default:
        return body_raw(d, type, out);
    }
}
static const char *class_name(unsigned class)
{
    enum {
        CLASS_RESERVED = 0,
        CLASS_CSNET = 2,
        CLASS_CHAOS = 3,
        CLASS_HESIOD = 4,
        CLASS_ANY = 255
    };
    static const char *const names[] = {
        [CLASS_RESERVED] = "0",         [DNSMSG_CLASS_INET] = "ClassINET",
        [CLASS_CSNET] = "ClassCSNET",   [CLASS_CHAOS] = "ClassCHAOS",
        [CLASS_HESIOD] = "ClassHESIOD",
    };
    if (class < sizeof names / sizeof names[0])
        return names[class];
    if (class == CLASS_ANY)
        return "ClassANY";
    return NULL;
}
const char *cli_dns_answer_read(const struct cli_dns_result *r, size_t *pos,
                                struct cli_dns_answer *a)
{
    struct dnsmsg_record rr = {0};
    int invalid = dnsmsg_record(r->wire, r->len, pos, a->name, &rr);
    const struct rdata data = {r->wire, r->len, rr.data, rr.data + rr.len};
    if (rr.type == DNSMSG_TYPE_TXT) {
        const char *err = body_txt(&data, r->body);
        if (err)
            return err;
    } else if (invalid || body(&data, rr.type, r->body))
        return bad_resource_length;
    add_dot(a->name);
    a->ttl = rr.ttl;
    a->body = r->body;
    const char *tn = record_type_name(rr.type), *cn = class_name(rr.class);
    if (tn)
        fmt(a->type, sizeof a->type, "Type%s", tn);
    else
        fmt(a->type, sizeof a->type, "%u", rr.type);
    if (cn)
        fmt_copy(a->class, sizeof a->class, cn);
    else
        fmt(a->class, sizeof a->class, "%u", rr.class);
    return NULL;
}

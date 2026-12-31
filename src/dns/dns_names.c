/* Reverse DNS, 4via6 and Bonjour name parsing.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

#include "base/dnsmsg.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "dns/dns_internal.h"
#include "dns/dns_query_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

int dns_name_reverse(const char *q, struct netaddr *out)
{
    size_t n = strlen(q);
    const char *v4 = ".in-addr.arpa.", *v6 = "ip6.arpa.";
    if (n > strlen(v4) && !strcmp(q + n - strlen(v4), v4)) {
        char ip[64];
        size_t len = n - strlen(v4);
        if (len >= sizeof ip)
            return 0;
        memcpy(ip, q, len);
        ip[len] = 0;
        if (netaddr_parse(out, ip) || out->family != AF_INET)
            return 0;
        uint8_t a = out->ip[0], b = out->ip[1];
        out->ip[0] = out->ip[3];
        out->ip[1] = out->ip[2];
        out->ip[2] = b;
        out->ip[3] = a;
        return 1;
    }
    if (n != 64 + strlen(v6) || strcmp(q + 64, v6) != 0)
        return 0;
    memset(out, 0, sizeof *out);
    out->family = AF_INET6;
    for (size_t i = 0; i < 32; i++) {
        if (q[i * 2 + 1] != '.')
            return 0;
        int val = hex_digit((unsigned char)q[i * 2]);
        if (val < 0)
            return 0;
        out->ip[15 - i / 2] |= (uint8_t)(val << (i % 2 ? 4 : 0));
    }
    return 1;
}
/* Go's base-zero uint32 spelling, including separators after radix prefixes. */
static int site_id(const char *s, uint32_t *out)
{
    unsigned base = 10, prefix = 0;
    if (s[0] == '0' && s[1]) {
        base = 8;
        prefix = 1;
        if (s[1] == 'x') {
            base = 16;
            prefix = 2;
        }
        if (s[1] == 'b') {
            base = 2;
            prefix = 2;
        }
        if (s[1] == 'o') {
            base = 8;
            prefix = 2;
        }
    }
    uint32_t n = 0;
    int digit = 0;
    for (unsigned i = prefix; s[i]; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '_') {
            if ((!digit && (!prefix || i != prefix)) || !s[i + 1])
                return 0;
            digit = 0;
            continue;
        }
        unsigned d = (unsigned)hex_digit(ch);
        if (d >= base || n > (UINT32_MAX - d) / base)
            return 0;
        n = n * base + d;
        digit = 1;
    }
    if (!digit)
        return 0;
    *out = n;
    return 1;
}
int dns_name_via(const char *q, unsigned type, struct netaddr *out)
{
    if (type != DNSMSG_TYPE_A && type != DNSMSG_TYPE_AAAA && type != DNSMSG_TYPE_ALL)
        return 0;
    const char *end = strchr(q, '.'), *sep = strstr(q, "-via-");
    if (!end || !sep || sep >= end)
        return 0;
    if (end[1] &&
        ((!dns_name_within("ts.net.", end + 1) || !strcmp(end + 1, "ts.net.")) &&
         (!dns_name_within("tailscale.net.", end + 1) || !strcmp(end + 1, "tailscale.net."))))
        return 0;
    char ip[64], site[64];
    size_t n = (size_t)(sep - q), sn = (size_t)(end - sep - 5);
    if (!n || n >= sizeof ip || !sn || sn >= sizeof site)
        return 0;
    for (size_t i = 0; i < n; i++) {
        ip[i] = q[i];
        if (ip[i] == '-')
            ip[i] = '.';
    }
    ip[n] = 0;
    memcpy(site, sep + 5, sn);
    site[sn] = 0;
    struct netaddr v4;
    if (netaddr_parse(&v4, ip) || v4.family != AF_INET || site[0] == '-' || site[0] == '+')
        return 0;
    uint32_t id;
    if (!site_id(site, &id))
        return 0;
    if (type == DNSMSG_TYPE_A) {
        out->family = 0;
        return 1;
    }
    static const struct netprefix via_range = NETADDR_VIA_RANGE;
    memcpy(out->ip, via_range.ip, via_range.bits / 8);
    for (unsigned i = 0; i < 4; i++)
        out->ip[8 + i] = (uint8_t)(id >> (24 - i * 8));
    memcpy(out->ip + 12, v4.ip, 4);
    out->family = AF_INET6;
    return 1;
}
int dns_name_bonjour(const char *q)
{
    const char *dot = strchr(q, '.');
    if (!dot || strncmp(dot + 1, LIT("_dns-sd._udp.")) != 0)
        return 0;
    size_t n = (size_t)(dot - q);
    return (n == 1 && (*q == 'b' || *q == 'r')) ||
        (n == 2 && (q[0] == 'd' || q[0] == 'l') && q[1] == 'b') ||
        (n == 2 && q[0] == 'd' && q[1] == 'r');
}

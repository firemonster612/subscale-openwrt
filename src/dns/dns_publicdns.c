/* Known public DNS providers that also serve DoH, by resolver IP, after Tailscale
 * net/dns/publicdns. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/hex.h"
#include "base/netaddr.h"
#include "dns/dns_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* Reference public DNS upgrades; keys and provider IDs stay in flash. */
static const char *const doh_urls[] = {
    "https://cloudflare-dns.com/dns-query",
    "https://security.cloudflare-dns.com/dns-query",
    "https://family.cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query",
    "https://dns11.quad9.net/dns-query",
    "https://dns10.quad9.net/dns-query",
    "https://dns.mullvad.net/dns-query",
    "https://adblock.dns.mullvad.net/dns-query",
    "https://base.dns.mullvad.net/dns-query",
    "https://extended.dns.mullvad.net/dns-query",
    "https://family.dns.mullvad.net/dns-query",
    "https://all.dns.mullvad.net/dns-query",
    "https://freedns.controld.com/p0",
    "https://freedns.controld.com/p1",
    "https://freedns.controld.com/p2",
    "https://freedns.controld.com/p3",
    "https://freedns.controld.com/family",
    "https://private.canadianshield.cira.ca/dns-query",
    "https://protected.canadianshield.cira.ca/dns-query",
    "https://family.canadianshield.cira.ca/dns-query",
    "https://wikimedia-dns.org/dns-query",
};
static const uint8_t doh4[][5] = {
    {1, 1, 1, 1, 0},         {1, 0, 0, 1, 0},         {1, 1, 1, 2, 1},
    {1, 0, 0, 2, 1},         {1, 1, 1, 3, 2},         {1, 0, 0, 3, 2},
    {8, 8, 8, 8, 3},         {8, 8, 4, 4, 3},         {9, 9, 9, 9, 4},
    {149, 112, 112, 112, 4}, {9, 9, 9, 11, 5},        {149, 112, 112, 11, 5},
    {9, 9, 9, 10, 6},        {149, 112, 112, 10, 6},  {194, 242, 2, 2, 7},
    {194, 242, 2, 3, 8},     {194, 242, 2, 4, 9},     {194, 242, 2, 5, 10},
    {194, 242, 2, 6, 11},    {194, 242, 2, 9, 12},    {76, 76, 2, 0, 13},
    {76, 76, 10, 0, 13},     {76, 76, 2, 1, 14},      {76, 76, 10, 1, 14},
    {76, 76, 2, 2, 15},      {76, 76, 10, 2, 15},     {76, 76, 2, 3, 16},
    {76, 76, 10, 3, 16},     {76, 76, 2, 4, 17},      {76, 76, 10, 4, 17},
    {149, 112, 121, 10, 18}, {149, 112, 122, 10, 18}, {149, 112, 121, 20, 19},
    {149, 112, 122, 20, 19}, {149, 112, 121, 30, 20}, {149, 112, 122, 30, 20},
    {185, 71, 138, 138, 21},
};
/* An IPv6 address as its eight 16-bit groups, in network byte order. */
#define V6(a, b, c, d, e, f, g, h) \
    (a) >> 8, (a) & 255, (b) >> 8, (b) & 255, (c) >> 8, (c) & 255, (d) >> 8, (d) & 255, (e) >> 8, \
        (e) & 255, (f) >> 8, (f) & 255, (g) >> 8, (g) & 255, (h) >> 8, (h) & 255
static const uint8_t doh6[][17] = {
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 0},
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001), 0},
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112), 1},
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002), 1},
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113), 2},
    {V6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003), 2},
    {V6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 3},
    {V6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844), 3},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe), 4},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9), 4},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x11), 5},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x11), 5},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x10), 6},
    {V6(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x10), 6},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x2), 7},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x3), 8},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x4), 9},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x5), 10},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x6), 11},
    {V6(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x9), 12},
    {V6(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0), 13},
    {V6(0x2606, 0x1a40, 0x1, 0, 0, 0, 0, 0), 13},
    {V6(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x1), 14},
    {V6(0x2606, 0x1a40, 0x1, 0, 0, 0, 0, 0x1), 14},
    {V6(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x2), 15},
    {V6(0x2606, 0x1a40, 0x1, 0, 0, 0, 0, 0x2), 15},
    {V6(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x3), 16},
    {V6(0x2606, 0x1a40, 0x1, 0, 0, 0, 0, 0x3), 16},
    {V6(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x4), 17},
    {V6(0x2606, 0x1a40, 0x1, 0, 0, 0, 0, 0x4), 17},
    {V6(0x2620, 0x10a, 0x80bb, 0, 0, 0, 0, 0x10), 18},
    {V6(0x2620, 0x10a, 0x80bc, 0, 0, 0, 0, 0x10), 18},
    {V6(0x2620, 0x10a, 0x80bb, 0, 0, 0, 0, 0x20), 19},
    {V6(0x2620, 0x10a, 0x80bc, 0, 0, 0, 0, 0x20), 19},
    {V6(0x2620, 0x10a, 0x80bb, 0, 0, 0, 0, 0x30), 20},
    {V6(0x2620, 0x10a, 0x80bc, 0, 0, 0, 0, 0x30), 20},
    {V6(0x2001, 0x67c, 0x930, 0, 0, 0, 0, 0x1), 21},
};
#undef V6

int dns_resolver_ip(const char *s, struct netaddr *ip)
{
    if (!netaddr_parse(ip, s)) {
        ip->port = 53;
        return 1;
    }
    char buf[64];
    const char *start = s, *end, *port;
    if (*s == '[') {
        start = s + 1;
        end = strchr(start, ']');
        if (!end || end[1] != ':')
            return 0;
        port = end + 2;
    } else {
        end = strchr(s, ':');
        if (!end)
            return 0;
        port = end + 1;
    }
    size_t n = (size_t)(end - start);
    if (!n || n >= sizeof buf || !*port)
        return 0;
    unsigned value = 0;
    for (; *port; port++) {
        if (!ascii_is_digit(*port) || value > 6553)
            return 0;
        value = value * 10 + (unsigned)(*port - '0');
    }
    if (!value || value > 65535)
        return 0;
    memcpy(buf, start, n);
    buf[n] = 0;
    if (netaddr_parse(ip, buf))
        return 0;
    ip->port = (uint16_t)value;
    return 1;
}
static const char nextdns[] = "https://dns.nextdns.io/";

const char *dns_doh(const char *s, char profile[DNS_DOH_PROFILE_MAX], int *only)
{
    struct netaddr ip;
    *only = 0;
    if (!dns_resolver_ip(s, &ip))
        return NULL;
    if (ip.family == AF_INET) {
        for (size_t i = 0; i < sizeof doh4 / sizeof *doh4; i++)
            if (!memcmp(ip.ip, doh4[i], 4))
                return doh_urls[doh4[i][4]];
    } else {
        for (size_t i = 0; i < sizeof doh6 / sizeof *doh6; i++)
            if (!memcmp(ip.ip, doh6[i], 16))
                return doh_urls[doh6[i][16]];
        if (ip.ip[0] == 0x2a && ip.ip[1] == 7 && ip.ip[2] == 0xa8 &&
            (ip.ip[3] == 0xc0 || ip.ip[3] == 0xc1) && !(ip.ip[4] & 0x80)) {
            memcpy(profile, nextdns, sizeof nextdns - 1);
            unsigned i = 4;
            while (i < 16 && !ip.ip[i])
                i++;
            hex_encode(profile + sizeof nextdns - 1, ip.ip + i, 16 - i);
            *only = 1;
            return profile;
        }
    }
    return NULL;
}

unsigned dns_doh_ips(const char *url, struct netaddr *ips, unsigned cap)
{
    unsigned n = 0;
    for (size_t i = 0; i < sizeof doh4 / sizeof *doh4 && n < cap; i++)
        if (!strcmp(url, doh_urls[doh4[i][4]])) {
            ips[n] = (struct netaddr){.family = AF_INET};
            memcpy(ips[n++].ip, doh4[i], 4);
        }
    for (size_t i = 0; i < sizeof doh6 / sizeof *doh6 && n < cap; i++)
        if (!strcmp(url, doh_urls[doh6[i][16]])) {
            ips[n] = (struct netaddr){.family = AF_INET6};
            memcpy(ips[n++].ip, doh6[i], 16);
        }
    if (n)
        return n;
    static const char *const control[] = {"76.76.2.22", "76.76.10.22", "2606:1a40::22",
                                          "2606:1a40:1::22"};
    if (!strncmp(url, "https://dns.controld.com/", sizeof "https://dns.controld.com/" - 1)) {
        for (; n < cap && n < 4; n++)
            netaddr_parse(&ips[n], control[n]);
        return n;
    }
    if (strncmp(url, nextdns, sizeof nextdns - 1) != 0)
        return 0;
    const char *hex = url + sizeof nextdns - 1;
    size_t len = strcspn(hex, "/?");
    if (!len || len > 24 || len % 2)
        return 0;
    uint8_t profile[12] = {0};
    if (hex_decode(profile, hex, len))
        return 0;
    static const char *const next[] = {"45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"};
    for (; n < cap && n < 4; n++) {
        netaddr_parse(&ips[n], next[n]);
        if (n >= 2)
            memcpy(ips[n].ip + 16 - len / 2, profile, len / 2);
    }
    return n;
}

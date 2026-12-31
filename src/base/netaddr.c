/* Parse, format and compare IPs, using Go netip's IPv6 spelling. */
#include "base/netaddr.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/parse.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

int netaddr_parse(struct netaddr *a, const char *text)
{
    *a = (struct netaddr){0};
    if (inet_pton(AF_INET, text, a->ip) == 1)
        a->family = AF_INET;
    else if (inet_pton(AF_INET6, text, a->ip) == 1)
        a->family = AF_INET6;
    else
        return -1;
    return 0;
}
static int parse_span(struct netaddr *a, const char *text, size_t n)
{
    char ip[NETADDR_TEXT_MAX];
    if (n >= sizeof ip)
        return -1;
    memcpy(ip, text, n);
    ip[n] = 0;
    return netaddr_parse(a, ip);
}
int netaddr_parse_zone(struct netaddr *a, const char *text, const char **zone)
{
    const char *percent = strchr(text, '%');
    *zone = NULL;
    if (!percent)
        return netaddr_parse(a, text);
    if (!percent[1] || parse_span(a, text, (size_t)(percent - text)) || a->family != AF_INET6)
        return -1;
    *zone = percent + 1;
    return 0;
}
int netaddr_parse_port_zone(struct netaddr *a, const char *text, const char **zone, size_t *len)
{
    const char *colon = strrchr(text, ':');
    if (!colon || colon == text)
        return -1;
    const char *start = text;
    size_t n = (size_t)(colon - text);
    if (*text == '[' && n > 2 && text[n - 1] == ']') {
        start++;
        n -= 2;
    }
    const char *percent = memchr(start, '%', n);
    if (percent) {
        size_t ip_len = (size_t)(percent - start);
        if (!zone || start == text || n == ip_len + 1)
            return -1;
        *zone = percent + 1;
        *len = n - ip_len - 1;
        n = ip_len;
    } else if (zone) {
        *zone = NULL;
        *len = 0;
    }
    uint64_t p;
    if (parse_span(a, start, n) || parse_u64(colon + 1, strlen(colon + 1), 10, &p) || p > 65535)
        return -1;
    if ((a->family == AF_INET6) != (*text == '['))
        return -1;
    a->port = (uint16_t)p;
    return 0;
}
int netaddr_parse_port(struct netaddr *a, const char *text)
{
    return netaddr_parse_port_zone(a, text, NULL, NULL);
}
int prefix_parse(struct netprefix *p, const char *text)
{
    const char *slash = strchr(text, '/');
    if (!slash || !slash[1] || (slash[1] == '0' && slash[2]))
        return -1;
    struct netaddr a;
    if (parse_span(&a, text, (size_t)(slash - text)))
        return -1;
    unsigned bits = 0, max = netaddr_bit_len(a.family);
    for (const char *d = slash + 1; *d; d++) {
        if (!ascii_is_digit(*d))
            return -1;
        bits = bits * 10 + (unsigned)(*d - '0');
        if (bits > max)
            return -1;
    }
    *p = (struct netprefix){.family = a.family, .bits = (uint8_t)bits};
    memcpy(p->ip, a.ip, 16);
    return 0;
}
int netaddr_format(const struct netaddr *a, char *text, size_t cap)
{
    static const uint8_t zero[12] = {0};
    /* libc may print IPv4-compatible IPv6 as ::192.0.2.1. Go uses hex
     * there, reserving dotted decimal for IPv4-mapped addresses. */
    if (a->family == AF_INET6 && !memcmp(a->ip, zero, 12) && (a->ip[12] || a->ip[13])) {
        size_t n =
            fmt(text, cap, "::%x:%x", a->ip[12] * 256u + a->ip[13], a->ip[14] * 256u + a->ip[15]);
        if (n >= cap) {
            errno = ENOSPC;
            return -1;
        }
        return 0;
    }
    return inet_ntop(a->family, a->ip, text, (socklen_t)cap) ? 0 : -1;
}
struct netaddr prefix_addr(const struct netprefix *p)
{
    struct netaddr a = {.family = p->family};
    memcpy(a.ip, p->ip, sizeof a.ip);
    return a;
}
struct netprefix prefix_host(const struct netaddr *a)
{
    struct netprefix p = {.family = a->family, .bits = (uint8_t)netaddr_bit_len(a->family)};
    memcpy(p.ip, a->ip, sizeof p.ip);
    return p;
}
int prefix_format(const struct netprefix *p, char *text, size_t cap)
{
    struct netaddr a = prefix_addr(p);
    if (netaddr_format(&a, text, cap))
        return -1;
    size_t n = strlen(text);
    return n + fmt(text + n, cap - n, "/%u", p->bits) < cap ? 0 : -1;
}
struct netprefix prefix_masked(const struct netprefix *p)
{
    struct netprefix masked = *p;
    uint8_t mask[16];
    prefix_mask(mask, p->bits);
    for (unsigned i = 0; i < sizeof mask; i++)
        masked.ip[i] &= mask[i];
    return masked;
}
size_t netaddr_format_port_zone(const struct netaddr *a, char *text, size_t cap, const char *zone,
                                size_t len)
{
    char ip[NETADDR_TEXT_MAX];
    if (netaddr_format(a, ip, sizeof ip))
        ip[0] = 0;
    if (zone)
        return fmt(text, cap, "[%s%%%.*s]:%u", ip, (int)len, zone, a->port);
    return fmt(text, cap, a->family == AF_INET6 ? "[%s]:%u" : "%s:%u", ip, a->port);
}
size_t netaddr_format_port(const struct netaddr *a, char *text, size_t cap)
{
    return netaddr_format_port_zone(a, text, cap, NULL, 0);
}
int netaddr_equal(const struct netaddr *a, const struct netaddr *b)
{
    return a->family == b->family && a->port == b->port &&
        !memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}
int netaddr_is_loopback(const struct netaddr *a)
{
    static const uint8_t v6[16] = {[15] = 1};
    if (a->family == AF_INET)
        return a->ip[0] == 127;
    return a->family == AF_INET6 && !memcmp(a->ip, v6, sizeof v6);
}
int netaddr_is_link_local_unicast(const struct netaddr *a)
{
    if (a->family == AF_INET)
        return a->ip[0] == 169 && a->ip[1] == 254;
    return a->family == AF_INET6 && a->ip[0] == 0xfe && (a->ip[1] & 0xc0) == 0x80;
}
int netaddr_is_private(const struct netaddr *a)
{
    const uint8_t *ip = a->ip;
    if (a->family == AF_INET)
        return ip[0] == 10 || (ip[0] == 172 && (ip[1] & 0xf0) == 16) ||
            (ip[0] == 192 && ip[1] == 168);
    return a->family == AF_INET6 && (ip[0] & 0xfe) == 0xfc;
}
int netaddr_is_multicast(const struct netaddr *a)
{
    if (a->family == AF_INET)
        return (a->ip[0] & 0xf0) == 0xe0;
    return a->family == AF_INET6 && a->ip[0] == 0xff;
}
int netaddr_is_4in6(const struct netaddr *a)
{
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return a->family == AF_INET6 && !memcmp(a->ip, prefix, 12);
}
void netaddr_unmap(struct netaddr *a)
{
    if (!netaddr_is_4in6(a))
        return;
    a->family = AF_INET;
    /* Byte i < 4 reads ip[12 + i] before the zeroing pass reaches it. */
    for (unsigned i = 0; i < 16; i++)
        a->ip[i] = i < 4 ? a->ip[i + 12] : 0;
}
void prefix_mask(uint8_t mask[16], unsigned bits)
{
    for (unsigned i = 0; i < 16; i++, bits = bits > 8 ? bits - 8 : 0)
        mask[i] = (uint8_t)(0xff00 >> (bits < 8 ? bits : 8));
}
int prefix_is_single(const struct netprefix *p)
{
    return p->bits == netaddr_bit_len(p->family);
}
int prefix_contains(const struct netprefix *p, const struct netaddr *a)
{
    uint8_t mask[16];
    if ((p->family != AF_INET && p->family != AF_INET6) || p->family != a->family ||
        p->bits > netaddr_bit_len(a->family))
        return 0;
    prefix_mask(mask, p->bits);
    for (unsigned i = 0; i < 16; i++)
        if ((p->ip[i] ^ a->ip[i]) & mask[i])
            return 0;
    return 1;
}
int prefix_equal(const struct netprefix *a, const struct netprefix *b)
{
    return a->family == b->family && a->bits == b->bits &&
        !memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}
uint32_t netaddr_hash(int family, const uint8_t *ip)
{
    uint64_t h = (uint64_t)family;
    for (unsigned i = 0; i < netaddr_ip_len(family); i += 4) {
        uint32_t word;
        memcpy(&word, ip + i, 4);
        h = (h ^ word) * UINT64_C(0x9e3779b97f4a7c15);
    }
    return (uint32_t)(h >> 32);
}
int netaddr_is_via(const struct netaddr *a)
{
    static const struct netprefix via_range = NETADDR_VIA_RANGE;
    return a->family == AF_INET6 && !memcmp(a->ip, via_range.ip, via_range.bits / 8);
}
struct netaddr netaddr_unmap_via(const struct netaddr *via)
{
    struct netaddr ipv4 = {.family = AF_INET, .port = via->port};
    memcpy(ipv4.ip, via->ip + sizeof via->ip - netaddr_ip_len(AF_INET), netaddr_ip_len(AF_INET));
    return ipv4;
}
int netaddr_is_tailscale(const struct netaddr *a)
{
    static const struct netprefix cgnat = NETADDR_CGNAT_RANGE, chromeos = NETADDR_CHROMEOS_VM_RANGE,
                                  ula = NETADDR_TAILSCALE_ULA_RANGE;
    return (prefix_contains(&cgnat, a) && !prefix_contains(&chromeos, a)) ||
        prefix_contains(&ula, a);
}

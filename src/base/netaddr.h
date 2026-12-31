/* IP addresses and prefixes as plain values: parse, format and compare, with no sockets. */
#ifndef SUBSCALE_NETADDR_H
#define SUBSCALE_NETADDR_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
struct netaddr {
    uint8_t family;
    uint8_t ip[16];
    uint16_t port;
};
/* Buffer bytes, NUL included, that always hold the text of netaddr_format,
 * prefix_format and netaddr_format_port. */
enum {
    NETADDR_TEXT_MAX = 46, /* INET6_ADDRSTRLEN */
    NETADDR_PREFIX_TEXT_MAX = 50,
    NETADDR_PORT_TEXT_MAX = 56
};
/* Address bytes for family: 4 for AF_INET, 16 otherwise. */
static inline unsigned netaddr_ip_len(int family)
{
    return family == AF_INET ? 4 : 16;
}
/* netip.Addr.BitLen: 32 for AF_INET, 128 otherwise. */
static inline unsigned netaddr_bit_len(int family)
{
    return family == AF_INET ? 32 : 128;
}
/* A per-family table's index: IPv4 first, then IPv6. */
enum netaddr_slot {
    NETADDR_V4,
    NETADDR_V6,
    NETADDR_SLOTS
};
/* family is AF_INET or AF_INET6. */
static inline enum netaddr_slot netaddr_slot(int family)
{
    return family == AF_INET6 ? NETADDR_V6 : NETADDR_V4;
}
static inline int netaddr_slot_family(enum netaddr_slot slot)
{
    return slot == NETADDR_V6 ? AF_INET6 : AF_INET;
}
/* netip.Addr.IsUnspecified: 0.0.0.0 or ::. A family other than these two is not. */
static inline int netaddr_is_unspecified(const struct netaddr *a)
{
    static const uint8_t zero[16];
    return (a->family == AF_INET || a->family == AF_INET6) &&
        !memcmp(a->ip, zero, netaddr_ip_len(a->family));
}
/* Address classes, as netip.Addr's methods name them, judged by a's family: an
 * IPv4-mapped IPv6 address is not unmapped first (netaddr_unmap does that). */
int netaddr_is_loopback(const struct netaddr *a);           /* 127.0.0.0/8, ::1 */
int netaddr_is_link_local_unicast(const struct netaddr *a); /* 169.254.0.0/16, fe80::/10 */
int netaddr_is_private(const struct netaddr *a);            /* RFC 1918, fc00::/7 */
int netaddr_is_multicast(const struct netaddr *a);          /* 224.0.0.0/4, ff00::/8 */
/* netip.Addr.Is4In6: an IPv4-mapped IPv6 address, ::ffff:a.b.c.d. */
int netaddr_is_4in6(const struct netaddr *a);
/* netip.Addr.Unmap: turn an IPv4-mapped IPv6 address into IPv4, in place. */
void netaddr_unmap(struct netaddr *a);
/* An IP prefix: AF_INET or AF_INET6, network-order bytes (IPv4 in the first four). */
struct netprefix {
    uint8_t family, bits, ip[16];
};
/* netip.Prefix.Addr: p's family and address bytes, port zero. */
struct netaddr prefix_addr(const struct netprefix *p);
/* netip.PrefixFrom(a, a.BitLen()): the prefix holding a's address alone, port dropped. */
struct netprefix prefix_host(const struct netaddr *a);
/* The netmask for bits, as 16 bytes; bytes past an IPv4 address's four are zero. */
void prefix_mask(uint8_t mask[16], unsigned bits);
/* Whether p covers one address: /32 for IPv4, /128 for IPv6. */
int prefix_is_single(const struct netprefix *p);
/* Whether a's IP lies inside p; families must match and be IPv4 or IPv6. */
int prefix_contains(const struct netprefix *p, const struct netaddr *a);
/* Same family, length and address bytes; host bits count. */
int prefix_equal(const struct netprefix *a, const struct netprefix *b);
/* A hash of family and the address's 4 or 16 bytes, for open-addressed tables. */
uint32_t netaddr_hash(int family, const uint8_t *ip);
/* AF_INET or AF_INET6, network-order IP bytes, host-order port. Parse clears port.
 * Text is a bare IP, without brackets, port or zone. Returns 0 or -1. */
int netaddr_parse(struct netaddr *a, const char *text);
/* A bare IP with an optional IPv6 interface zone. The zone borrows text. */
int netaddr_parse_zone(struct netaddr *a, const char *text, const char **zone);
/* netip.ParseAddrPort: ip:port, with IPv6 (and only IPv6) in brackets, no zone.
 * Returns 0 or -1. */
int netaddr_parse_port(struct netaddr *a, const char *text);
/* Allows an optional opaque IPv6 zone, returned as a span borrowing text. With
 * zone NULL, zones are rejected. */
int netaddr_parse_port_zone(struct netaddr *a, const char *text, const char **zone, size_t *len);
/* netip.ParsePrefix: a bare IP, "/" and decimal bits without leading zeros. Host
 * bits are kept. Returns 0 or -1. */
int prefix_parse(struct netprefix *p, const char *text);
/* Go netip spelling, without port. -1 on a buffer shorter than NETADDR_TEXT_MAX needs. */
int netaddr_format(const struct netaddr *a, char *text, size_t cap);
/* netip.Prefix.String: the address, "/" and bits. 0, or -1 on short buffer. */
int prefix_format(const struct netprefix *p, char *text, size_t cap);
/* netip.Prefix.Masked: p with its host bits cleared. */
struct netprefix prefix_masked(const struct netprefix *p);
/* netip.AddrPort spelling, ip:port or [ip]:port. Returns the length. */
size_t netaddr_format_port(const struct netaddr *a, char *text, size_t cap);
size_t netaddr_format_port_zone(const struct netaddr *a, char *text, size_t cap, const char *zone,
                                size_t len);
/* tsaddr's ranges, as struct netprefix initializers. */
#define NETADDR_CGNAT_RANGE {AF_INET, 10, {100, 64}}            /* 100.64.0.0/10 */
#define NETADDR_CHROMEOS_VM_RANGE {AF_INET, 23, {100, 115, 92}} /* 100.115.92.0/23 */
#define NETADDR_TAILSCALE_ULA_RANGE \
    {AF_INET6, 48, {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}} /* fd7a:115c:a1e0::/48 */
#define NETADDR_VIA_RANGE \
    {AF_INET6, 64, {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a}} /* fd7a:115c:a1e0:b1a::/64 */
int netaddr_is_via(const struct netaddr *a);
/* Extract the embedded IPv4 address from a 4via6 address and preserve its port. */
struct netaddr netaddr_unmap_via(const struct netaddr *via);
/* tsaddr.IsTailscaleIP: the CGNAT range minus ChromeOS's VM range, or the ULA range. */
int netaddr_is_tailscale(const struct netaddr *a);
/* Same address family and IP bytes, regardless of port. */
static inline int netaddr_ip_equal(const struct netaddr *a, const struct netaddr *b)
{
    return a->family == b->family && !memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}
/* Same family, IP and port. */
int netaddr_equal(const struct netaddr *a, const struct netaddr *b);
#endif

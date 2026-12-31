/* Encode and incrementally decode the SOCKS5 protocol without allocating. */
#include "proxy/socks5.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

int socks5_greeting(const uint8_t *p, size_t n, uint8_t method)
{
    if (n < 2)
        return 0;
    if (p[0] != SOCKS5_VERSION)
        return -1;
    size_t size = 2u + p[1];
    if (n < size)
        return 0;
    return memchr(p + 2, method, p[1]) ? (int)size : -1;
}
static unsigned credential(const uint8_t *p, size_t n, const char *expected)
{
    size_t len = strlen(expected);
    unsigned diff = n != len;
    for (size_t i = 0; i < n; i++)
        diff |= p[i] ^ (i < len ? (unsigned char)expected[i] : 0);
    return diff;
}
int socks5_auth(const uint8_t *p, size_t n, const char *user, const char *password)
{
    if (n < 2)
        return 0;
    if (p[0] != SOCKS5_PASSWORD_AUTH_VERSION)
        return -1;
    size_t usersize = p[1], offset = 2 + usersize;
    if (n <= offset || n < offset + 1u + p[offset])
        return 0;
    unsigned u = credential(p + 2, usersize, user);
    unsigned pw = credential(p + offset + 1, p[offset], password);
    return (u | pw) ? -1 : (int)(offset + 1u + p[offset]);
}
static int address(const uint8_t *p, size_t n, struct socks5_addr *dst)
{
    if (!n)
        return 0;
    size_t bytes, offset = 1;
    if (p[0] == SOCKS5_IPV4 || p[0] == SOCKS5_IPV6)
        bytes = netaddr_ip_len(p[0] == SOCKS5_IPV4 ? AF_INET : AF_INET6);
    else if (p[0] == SOCKS5_DOMAIN_NAME) {
        if (n < 2)
            return 0;
        bytes = p[1];
        offset = 2;
    } else
        return -1;
    if (n < offset + bytes + 2)
        return 0;
    if (p[0] == SOCKS5_DOMAIN_NAME) {
        if (memchr(p + offset, 0, bytes))
            return -1;
        memcpy(dst->host, p + offset, bytes);
        dst->host[bytes] = 0;
    } else {
        struct netaddr ip = {.family = p[0] == SOCKS5_IPV4 ? AF_INET : AF_INET6};
        memcpy(ip.ip, p + offset, bytes);
        if (netaddr_format(&ip, dst->host, sizeof dst->host))
            return -1;
    }
    dst->port = be16(p + offset + bytes);
    return (int)(offset + bytes + 2);
}
int socks5_parse(const uint8_t *p, size_t n, struct socks5_request *r)
{
    if (n < 3)
        return 0;
    if (p[0] != SOCKS5_VERSION || p[2])
        return -1;
    int size = address(p + 3, n - 3, &r->dst);
    r->command = p[1];
    return size > 0 ? size + 3 : size;
}
int socks5_udp_parse(const uint8_t *p, size_t n, struct socks5_addr *dst)
{
    if (n < 4 || p[0] || p[1] || p[2])
        return -1;
    int size = address(p + 3, n - 3, dst);
    return size > 0 ? size + 3 : -1;
}
size_t socks5_reply(uint8_t out[SOCKS5_MAX_FRAME], uint8_t code, const struct socks5_addr *bound)
{
    out[0] = SOCKS5_VERSION;
    out[1] = code;
    out[2] = 0;
    struct netaddr ip = {.family = AF_INET};
    size_t n = 4;
    if (bound && netaddr_parse(&ip, bound->host)) {
        n = strlen(bound->host);
        if (n > 255)
            return 0;
        out[3] = SOCKS5_DOMAIN_NAME;
        out[4] = (uint8_t)n;
        memcpy(out + 5, bound->host, n);
        n += 5;
    } else {
        netaddr_unmap(&ip);
        out[3] = ip.family == AF_INET ? SOCKS5_IPV4 : SOCKS5_IPV6;
        n = netaddr_ip_len(ip.family);
        memcpy(out + 4, ip.ip, n);
        n += 4;
    }
    put_be16(out + n, bound ? bound->port : 0);
    return n + 2;
}

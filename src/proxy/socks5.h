/* Bounded RFC 1928 addresses, requests and replies, and RFC 1929 authentication. */
#ifndef SUBSCALE_SOCKS5_H
#define SUBSCALE_SOCKS5_H
#include <stddef.h>
#include <stdint.h>
enum {
    SOCKS5_MAX_FRAME = 262
};
enum {
    SOCKS5_VERSION = 5,
    SOCKS5_PASSWORD_AUTH_VERSION = 1
};
enum socks5_method {
    SOCKS5_NO_AUTH_REQUIRED = 0,
    SOCKS5_PASSWORD_AUTH = 2,
    SOCKS5_NO_ACCEPTABLE_METHODS = 255
};
enum socks5_auth_status {
    SOCKS5_AUTH_SUCCESS = 0,
    SOCKS5_AUTH_FAILURE = 1
};
enum socks5_command {
    SOCKS5_CONNECT = 1,
    SOCKS5_UDP_ASSOCIATE = 3
};
enum socks5_addr_type {
    SOCKS5_IPV4 = 1,
    SOCKS5_DOMAIN_NAME = 3,
    SOCKS5_IPV6 = 4
};
enum socks5_reply_code {
    SOCKS5_SUCCESS = 0,
    SOCKS5_GENERAL_FAILURE = 1,
    SOCKS5_COMMAND_NOT_SUPPORTED = 7
};
struct socks5_addr {
    char host[256];
    uint16_t port;
};
struct socks5_request {
    struct socks5_addr dst;
    uint8_t command;
};
/* Positive bytes consumed, zero for an incomplete frame, -1 for invalid input.
 * Authentication compares both configured credentials in constant time. */
int socks5_greeting(const uint8_t *p, size_t n, uint8_t method);
int socks5_auth(const uint8_t *p, size_t n, const char *user, const char *password);
int socks5_parse(const uint8_t *p, size_t n, struct socks5_request *r);
/* Datagram header length, or -1. Fragmented datagrams are unsupported. */
int socks5_udp_parse(const uint8_t *p, size_t n, struct socks5_addr *dst);
/* A NULL bound emits the zero IPv4 endpoint. */
size_t socks5_reply(uint8_t out[SOCKS5_MAX_FRAME], uint8_t code, const struct socks5_addr *bound);
#endif

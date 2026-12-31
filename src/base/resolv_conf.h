/* The system resolver configuration from resolv.conf, reread when the file changes. */
#ifndef SUBSCALE_RESOLV_CONF_H
#define SUBSCALE_RESOLV_CONF_H
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include <stdint.h>

enum {
    RESOLV_CONF_SERVERS = 3, /* nameserver lines read, as glibc's MAXNS */
    RESOLV_CONF_SEARCHES = 6 /* search domains read */
};
struct resolv_conf {
    struct netaddr servers[RESOLV_CONF_SERVERS]; /* port 53 */
    uint32_t scopes[RESOLV_CONF_SERVERS];        /* IPv6 scope IDs */
    char searches[RESOLV_CONF_SEARCHES][DNSMSG_NAME_MAX + 1];
    unsigned nservers, nsearch, ndots;
};
/* A nameserver as resolv.conf writes it: an IP with an optional %zone, an interface
 * name or a numeric scope ID, on port 53. Returns 0, or -1 when either part is invalid. */
int resolv_conf_parse_server(const char *text, struct netaddr *addr, uint32_t *scope);
/* Selects a borrowed path, or /etc/resolv.conf for NULL, and forgets the loaded file. */
void resolv_conf_set_path(const char *path);
/* The configuration, reread when the file's stat changed, checked at most every 5 s.
 * Missing files give loopback DNS servers and the hostname's domain as the search list.
 * Reads up to three nameservers and six search domains of at most 253 bytes; only options
 * ndots:N is honored, clamped to 0..15 with default 1. Valid until the next call. */
const struct resolv_conf *resolv_conf_current(void);
#endif

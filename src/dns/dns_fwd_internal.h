/* Private to the upstream forwarder and its socket transports. */
#ifndef SUBSCALE_DNS_FWD_INTERNAL_H
#define SUBSCALE_DNS_FWD_INTERNAL_H
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "dns/dns_fwd.h"
#include <stddef.h>
#include <stdint.h>

enum {
    DNS_UDP_REPLY_MAX = 4095
};
/* Forwarder timing in loop milliseconds. */
enum {
    DNS_FWD_DEADLINE_MS = 10000,    /* a forwarded query's whole lifetime */
    DNS_FWD_TCP_FALLBACK_MS = 2000, /* delay before racing a pending UDP leg */
    DNS_FWD_TCP_TIMEOUT_MS = 5000   /* one TCP exchange */
};
/* What forward_query.saved holds: nothing, the first SERVFAIL or REFUSED reply, or the
 * first truncated UDP reply, the TCP client's fallback, which supersedes an error. */
enum {
    DNS_FWD_SAVED_NONE,
    DNS_FWD_SAVED_ERROR,
    DNS_FWD_SAVED_TRUNCATED
};

/* UDP and TCP race independently. Only the UDP leg's phases and the
 * alternative DoH leg are mutually exclusive. */
enum dns_fwd_state {
    DNS_FWD_UDP_WAITING,
    DNS_FWD_UDP_ACTIVE,
    DNS_FWD_UDP_DONE,
    DNS_FWD_UDP_TRUNCATED,
    DNS_FWD_DOH_ACTIVE,
    DNS_FWD_DOH_DONE
};
enum dns_fwd_result {
    DNS_FWD_SOFT_ERROR = -1,
    DNS_FWD_INVALID = 0,
    DNS_FWD_COMPLETE = 1,
    DNS_FWD_PENDING
};

struct forward_query;
struct upstream {
    struct conn udp, tcp;
    struct netaddr addr;
    uint32_t scope;
    struct forward_query *query;
    uint64_t start, tcp_deadline;
    size_t sent, received, need;
    uint8_t buf[DNS_FWD_PACKET + 2], *large;
    enum dns_fwd_state state;
    uint8_t tcp_done, first_error, second_error;
    /* A numeric IP address with optional IPv6 zone and port. */
    char diagnostic_addr[72];
};
struct forward_query {
    struct upstream servers[DNS_FWD_UPSTREAMS];
    struct loop_timer timer;
    struct dns_fwd_completion completion;
    uint64_t deadline;
    size_t len, saved_len;
#ifndef UTS_OMIT_DNS
    const struct dns_config *health_config;
    char *health_servers;
    struct dns_resolver_ref health_resolvers;
#endif
    uint16_t id, original, limit;
    uint8_t tcp, count, non_refused, saved_kind, error_server;
    uint8_t query[DNS_FWD_PACKET + 2], saved[DNS_UDP_REPLY_MAX];
};
void dns_fwd_udp_start(struct upstream *s);
void dns_fwd_udp_close(struct upstream *s);
void dns_fwd_tcp_start(struct upstream *s);
void dns_fwd_success(struct forward_query *q, uint8_t *p, size_t n);
void dns_fwd_failed(struct forward_query *q);
/* The transport supplies a response of at least DNSMSG_HEADER bytes. */
enum dns_fwd_result dns_fwd_response(struct upstream *s, uint8_t *p, size_t n,
                                     enum dns_fwd_transport transport);
size_t dns_fwd_truncate_udp(uint8_t *p, size_t n);

#ifndef UTS_OMIT_DNS
void dns_fwd_health_clear(void);
void dns_fwd_health_start(struct forward_query *q, const struct dns_config *c,
                          const struct dns_forward *route);
void dns_fwd_health_timeout(const struct forward_query *q);
void dns_fwd_health_snapshot(struct forward_query *q);
void dns_fwd_health_release(struct forward_query *q);
#else
static inline void dns_fwd_health_clear(void)
{
}
static inline void dns_fwd_health_start(struct forward_query *q, const struct dns_config *c,
                                        const struct dns_forward *route)
{
    (void)q;
    (void)c;
    (void)route;
}
static inline void dns_fwd_health_snapshot(struct forward_query *q)
{
    (void)q;
}
static inline void dns_fwd_health_release(struct forward_query *q)
{
    (void)q;
}
static inline void dns_fwd_health_timeout(const struct forward_query *q)
{
    (void)q;
}
#endif
#endif

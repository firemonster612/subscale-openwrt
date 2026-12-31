/* Quad100 inside the engine: its DNS configuration, the DNS it serves, and its conn listeners. */
#ifndef SUBSCALE_ENGINE_DNS_H
#define SUBSCALE_ENGINE_DNS_H
#include "base/netaddr.h"
#include "conn/conn.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"
struct netmap;

/* engine_dns_config.c: rebuild DNS on netmap or CorpDNS changes; NULL cancels all DNS state. */
void engine_dns_config(const struct netmap *nm, const struct ipn_prefs *prefs);
struct dns_config;
/* The snapshot Quad100 serves, or NULL while there is none. */
struct dns_config *engine_dns_current(void);
/* engine_dns.c: end forwarded queries and the UDP clients waiting on them, and either wake
 * each stream that waited on a forward to read on, or end the streams too. */
enum engine_dns_cancel {
    ENGINE_DNS_CANCEL_FORWARDS,
    ENGINE_DNS_CANCEL_ALL
};
void engine_dns_cancel(enum engine_dns_cancel what);
/* Consume all Quad100 traffic before the outbound packet filter and routing. */
int engine_dns_receive(const struct packet *q);
struct conn *engine_dns_accept(struct conn_listener *l, const struct netaddr *peer);
#ifndef UTS_OMIT_NETSTACK
void engine_quad100_init(void);
int engine_quad100_loopback(const struct packet *q);
struct netaddr engine_quad100_target(const struct netaddr *dst);
/* Bind or retire Quad100 conn listeners and refresh the HTTP status page. */
int engine_quad100_config(const struct netmap *map);
#else
static inline int engine_quad100_loopback(const struct packet *q)
{
    (void)q;
    return 0;
}
#endif
#endif

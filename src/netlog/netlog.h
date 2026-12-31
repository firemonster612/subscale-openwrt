/* Network flow accounting hooks for the engine and magicsock. */
#ifndef SUBSCALE_NETLOG_H
#define SUBSCALE_NETLOG_H

#include <stddef.h>
#include <stdint.h>

struct netmap;
struct packet;
struct netaddr;
struct node_public;
typedef int netlog_route_fn(const struct netaddr *addr);

#ifndef UTS_OMIT_NETLOG
void netlog_configure(const struct netmap *map, netlog_route_fn *subnet);
void netlog_stop(void);
/* After the daemon services close, drive pending log uploads for at most five seconds. */
void netlog_shutdown(void);
int netlog_active(void);
void netlog_virtual(const struct packet *packet, int receive);
void netlog_physical(const struct node_public *peer, const struct netaddr *endpoint,
                     unsigned packets, size_t bytes, int receive);
#else
static inline void netlog_configure(const struct netmap *map, netlog_route_fn *subnet)
{
    (void)map;
    (void)subnet;
}
static inline void netlog_stop(void)
{
}
static inline void netlog_shutdown(void)
{
}
static inline int netlog_active(void)
{
    return 0;
}
static inline void netlog_virtual(const struct packet *packet, int receive)
{
    (void)packet;
    (void)receive;
}
static inline void netlog_physical(const struct node_public *peer, const struct netaddr *endpoint,
                                   unsigned packets, size_t bytes, int receive)
{
    (void)peer;
    (void)endpoint;
    (void)packets;
    (void)bytes;
    (void)receive;
}
#endif
#endif

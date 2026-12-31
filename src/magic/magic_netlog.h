/* Count received WireGuard datagrams on their magicsock paths. */
#ifndef SUBSCALE_MAGIC_NETLOG_H
#define SUBSCALE_MAGIC_NETLOG_H

#include <stddef.h>

struct disco_public;
struct magic_addr;
struct magic_src;
struct netaddr;
struct node_public;
struct path;
#ifndef UTS_OMIT_NETLOG
void magic_netlog_bind(const struct path *p, const struct magic_addr *addr);
void magic_netlog_forget(const struct path *p);
void magic_netlog_unbind(const struct path *p, const struct netaddr *addr);
void magic_netlog_ping(const struct magic_src *src, const struct disco_public *sender,
                       const struct node_public *claimed);
void magic_netlog_receive(const struct magic_src *src, unsigned packets, size_t bytes);
#else
static inline void magic_netlog_bind(const struct path *p, const struct magic_addr *addr)
{
    (void)p;
    (void)addr;
}
static inline void magic_netlog_forget(const struct path *p)
{
    (void)p;
}
static inline void magic_netlog_unbind(const struct path *p, const struct netaddr *addr)
{
    (void)p;
    (void)addr;
}
static inline void magic_netlog_ping(const struct magic_src *src, const struct disco_public *sender,
                                     const struct node_public *claimed)
{
    (void)src;
    (void)sender;
    (void)claimed;
}
static inline void magic_netlog_receive(const struct magic_src *src, unsigned packets, size_t bytes)
{
    (void)src;
    (void)packets;
    (void)bytes;
}
#endif
#endif

/* Configure the bounded, single-threaded IP stack for the overlay MTU. */
#ifndef SUBSCALE_LWIPOPTS_H
#define SUBSCALE_LWIPOPTS_H
#include "base/feature.h"
#include "tailcfg/tailcfg.h"

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_CALLBACK_API 1
#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_IPV6_NUM_ADDRESSES 2
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_RAW 0
#define LWIP_IGMP 0
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_ND6_QUEUEING 0
#define LWIP_STATS 1
#define LWIP_STATS_DISPLAY 0
#define LINK_STATS 0
#define IP_STATS 0
#define ICMP_STATS 0
#define UDP_STATS 0
#define TCP_STATS 0
#define IP6_STATS 0
#define ICMP6_STATS 0
#define ND6_STATS 0
#define MEM_STATS 1
#define LWIP_DHCP 0
#define LWIP_IPV6_DHCP6 0
#define LWIP_AUTOIP 0
#define LWIP_ACD 0
#define LWIP_DNS 0
#define IP_FRAG 0
#define IP_REASSEMBLY 0
#define LWIP_IPV6_FRAG 0
#define LWIP_IPV6_REASS 0
#ifndef __SANITIZE_ADDRESS__
#define LWIP_NOASSERT 1
#endif

#define TCP_MSS (TAILCFG_MTU - 40)
#define UDP_TTL 64
#define TCP_WND (16 * TCP_MSS)
#define TCP_SND_BUF (16 * TCP_MSS)
#define LWIP_WND_SCALE 0
#define TCP_SND_QUEUELEN 64
#define TCP_QUEUE_OOSEQ 1
/* Keep a full window of 128-byte segments, with room for a short tail. */
#define NETSTACK_OOSEQ_SEGMENT_SIZE 128
#define TCP_OOSEQ_MAX_PBUFS ((TCP_WND / NETSTACK_OOSEQ_SEGMENT_SIZE) + 1)
#define LWIP_TCP_KEEPALIVE 1
/* Half-open connections per listener. gVisor answers a flood with SYN cookies; for a SYN past
 * this, netstack_budget.c aborts a half-open connection of the same listener instead. */
#define TCP_LISTEN_BACKLOG 1
#define TCP_DEFAULT_LISTEN_BACKLOG 16
/* TIME_WAIT lasts 2 * TCP_MSL: 60 s, gVisor's DefaultTCPTimeWaitTimeout. */
#define TCP_MSL 30000UL
#define SO_REUSE 1
#define LWIP_TCP_PCB_NUM_EXT_ARGS 1
#define MEMP_MEM_MALLOC 1
/* Serve can register thousands of listening PCBs alongside the connection reserves in
 * netstack_budget.c. lwIP initializes only the heap's two boundary headers. */
#define MEM_SIZE ((384 + 384 * UTS_HAS_SERVE) * 1024)
#define MEM_ALIGNMENT 8

#define LWIP_HOOK_FILENAME "netstack/lwip_hooks.h"
#define LWIP_HOOK_IP4_ROUTE_SRC(src, dst) ((void)(src), (void)(dst), netif_default)
#define LWIP_HOOK_IP6_ROUTE(src, dst) ((void)(src), (void)(dst), netif_default)
#define LWIP_HOOK_TCP_ISN(local, lp, remote, rp) netstack_lwip_isn(local, lp, remote, rp)
#endif

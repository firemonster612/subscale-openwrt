/* Own the bounded lwIP interfaces, packet I/O and event-loop timer. */
#include "netstack/netstack.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "lwip/arch.h"
#include "lwip/def.h"
#include "lwip/err.h"
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip6_addr.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "netmap/netmap.h"
#include "netmap/netmap_vip.h"
#include "netstack/netstack_internal.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

struct netstack_address {
    struct netif netif;
    struct netaddr addr;
    unsigned refs;
};
static struct netstack_state {
    struct netif main, service, locals[TAILCFG_MAX_LOCAL_ADDRS];
    struct loop_timer timer;
    uint8_t *buffer;
    void (*output)(size_t);
    int (*is_peer)(const struct netaddr *);
    uint8_t source[2];
    int initialized;
} netstack;
static struct netstack_address netstack_addresses[NETSTACK_FORWARD_ADDRESSES];
#ifndef UTS_OMIT_SERVE
/* lwIP has 255 netif indices. Leave room for main, service, local and forwarded addresses. */
_Static_assert(NETMAP_VIP_MAX + NETSTACK_FORWARD_ADDRESSES + TAILCFG_MAX_LOCAL_ADDRS + 2 <= 255,
               "VIPs must leave room for every other lwIP interface");
static struct netstack_address netstack_vips[NETMAP_VIP_MAX];
static unsigned netstack_vip_span;
#endif

void netstack_arm_timer(void)
{
    uint32_t delay = sys_timeouts_sleeptime();
    if (delay == SYS_TIMEOUTS_SLEEPTIME_INFINITE)
        loop_timer_stop(&netstack.timer);
    else
        loop_timer_set(&netstack.timer, delay ? delay : 1);
}
static void timeout(struct loop_timer *timer)
{
    (void)timer;
    sys_check_timeouts();
    netstack_arm_timer();
}
static err_t output4(struct netif *netif, struct pbuf *p, const ip4_addr_t *dst)
{
    (void)netif;
    (void)dst;
    if (p->tot_len > TAILCFG_MTU || !netstack.output)
        return ERR_IF;
    if (pbuf_copy_partial(p, netstack.buffer, p->tot_len, 0) != p->tot_len)
        return ERR_BUF;
    netstack.output(p->tot_len);
    return ERR_OK;
}
static err_t output_udp_fragments(const struct pbuf *p)
{
    if (!netstack.output || pbuf_get_at(p, PACKET_IP6_NEXT_OFFSET) != PROTO_UDP)
        return ERR_IF;
    enum {
        FRAGMENT_HEADER = PACKET_IP6_HEADER_LEN + PACKET_IP6_FRAGMENT_HEADER_LEN,
        FRAGMENT_PAYLOAD = (TAILCFG_MTU - FRAGMENT_HEADER) & ~7
    };
    uint32_t id;
    random_bytes(&id, sizeof id);
    uint8_t *ip = netstack.buffer, *fragment = ip + PACKET_IP6_HEADER_LEN;
    size_t length = p->tot_len - PACKET_IP6_HEADER_LEN;
    for (size_t off = 0; off < length; off += FRAGMENT_PAYLOAD) {
        size_t left = length - off;
        size_t n = left < FRAGMENT_PAYLOAD ? left : FRAGMENT_PAYLOAD;
        if (pbuf_copy_partial(p, ip, PACKET_IP6_HEADER_LEN, 0) != PACKET_IP6_HEADER_LEN ||
            pbuf_copy_partial(p, ip + FRAGMENT_HEADER, (u16_t)n,
                              (u16_t)(PACKET_IP6_HEADER_LEN + off)) != n)
            return ERR_BUF;
        ip[PACKET_IP6_NEXT_OFFSET] = PROTO_IPV6_FRAGMENT;
        put_be16(ip + PACKET_IP6_PAYLOAD_LEN_OFFSET,
                 (uint16_t)(PACKET_IP6_FRAGMENT_HEADER_LEN + n));
        fragment[PACKET_IP6_FRAGMENT_NEXT_OFFSET] = PROTO_UDP;
        fragment[1] = 0;
        put_be16(fragment + PACKET_IP6_FRAGMENT_BLOCKS_OFFSET, (uint16_t)(off | (left > n)));
        put_be32(fragment + 4, id);
        netstack.output(FRAGMENT_HEADER + n);
    }
    return ERR_OK;
}
static err_t output6(struct netif *netif, struct pbuf *p, const ip6_addr_t *dst)
{
    (void)dst;
    if (p->tot_len > TAILCFG_MTU)
        return output_udp_fragments(p);
    return output4(netif, p, NULL);
}
static err_t setup(struct netif *netif)
{
    netif->name[0] = 't';
    netif->name[1] = 's';
    netif->mtu = TAILCFG_MTU;
    netif->output = output4;
    netif->output_ip6 = output6;
    return ERR_OK;
}
static void add_interface(struct netif *netif, const struct netprefix *addr)
{
    ip4_addr_t ip4 = {0}, mask = {PP_HTONL(0xffffffff)}, gateway = {0};
    memset(netif, 0, sizeof *netif);
    if (addr && addr->family == AF_INET)
        memcpy(&ip4.addr, addr->ip, 4);
    (void)netif_add(netif, &ip4, &mask, &gateway, NULL, setup, ip_input);
    if (addr && addr->family == AF_INET6) {
        ip6_addr_t ip6;
        ip6_addr_set_zero(&ip6);
        memcpy(ip6.addr, addr->ip, 16);
        netif_ip6_addr_set(netif, 0, &ip6);
        netif_ip6_addr_set_state(netif, 0, IP6_ADDR_PREFERRED);
    }
    netif_set_link_up(netif);
    netif_set_up(netif);
}
void netstack_init(uint8_t *buffer, void (*output)(size_t))
{
    if (!netstack.initialized) {
        lwip_init();
        netstack_conn_init();
        netstack.initialized = 1;
    } else
        sys_restart_timeouts();
    netstack.buffer = buffer;
    netstack.output = output;
    netstack.timer.cb = timeout;
    add_interface(&netstack.main, NULL);
    const struct netprefix service = {.family = AF_INET, .bits = 32, .ip = TAILCFG_SERVICE_IP4};
    add_interface(&netstack.service, &service);
    const uint8_t service6[] = TAILCFG_SERVICE_IP6;
    ip6_addr_t ip6;
    ip6_addr_set_zero(&ip6);
    memcpy(ip6.addr, service6, sizeof service6);
    netif_ip6_addr_set(&netstack.service, 0, &ip6);
    netif_ip6_addr_set_state(&netstack.service, 0, IP6_ADDR_PREFERRED);
    netif_set_default(&netstack.main);
    netstack_arm_timer();
}
static struct netif *local_interface(const struct netprefix *addr)
{
    for (size_t i = 0; i < TAILCFG_MAX_LOCAL_ADDRS; i++) {
        struct netif *n = &netstack.locals[i];
        if (!netif_is_up(n))
            continue;
        if (addr->family == AF_INET && !memcmp(&netif_ip4_addr(n)->addr, addr->ip, 4))
            return n;
        if (addr->family == AF_INET6 && ip6_addr_isvalid(netif_ip6_addr_state(n, 0)) &&
            !memcmp(netif_ip6_addr(n, 0)->addr, addr->ip, 16))
            return n;
    }
    return NULL;
}
int netstack_reconfig(const struct netmap *map)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    uint32_t retained = 0;
    size_t count = 0;
    netstack.source[0] = netstack.source[1] = TAILCFG_MAX_LOCAL_ADDRS;
    for (const struct nm_prefix *a = self ? netmap_first(map, self->addresses) : NULL; a;
         a = netmap_next(map, a)) {
        if (count++ == TAILCFG_MAX_LOCAL_ADDRS) {
            (void)netstack_reconfig(NULL);
            return -1;
        }
        struct netif *n = local_interface(&a->prefix);
        if (n)
            retained |= 1u << (n - netstack.locals);
    }
    /* lwIP 2.2.1 aborts bound TCP connections in netif_remove(). */
    for (size_t i = 0; i < TAILCFG_MAX_LOCAL_ADDRS; i++)
        if (netif_is_up(&netstack.locals[i]) && !(retained & (1u << i)))
            netif_remove(&netstack.locals[i]);
    for (const struct nm_prefix *a = self ? netmap_first(map, self->addresses) : NULL; a;
         a = netmap_next(map, a)) {
        struct netif *n = local_interface(&a->prefix);
        for (size_t i = 0; !n && i < TAILCFG_MAX_LOCAL_ADDRS; i++)
            if (!netif_is_up(&netstack.locals[i])) {
                n = &netstack.locals[i];
                add_interface(n, &a->prefix);
            }
        unsigned family = a->prefix.family == AF_INET6;
        if (n && netstack.source[family] == TAILCFG_MAX_LOCAL_ADDRS)
            netstack.source[family] = (uint8_t)(n - netstack.locals);
    }
    return 0;
}
void netstack_input_packet(const struct packet *q)
{
    size_t n = q->n;
    if (n > TAILCFG_MTU || netstack_time_wait(q) || netstack_paused(q) ||
        !netstack_budget_input(q, n))
        return;
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)n, PBUF_RAM);
    if (!p)
        return;
    if (pbuf_take(p, q->b, (u16_t)n) != ERR_OK || netstack.main.input(p, &netstack.main) != ERR_OK)
        pbuf_free(p);
    netstack_arm_timer();
}
void netstack_input(const uint8_t *ip, size_t n)
{
    struct packet q;
    if (n && n <= TAILCFG_MTU && !packet_parse(&q, ip, n))
        netstack_input_packet(&q);
}
void netstack_ip(ip_addr_t *ip, const struct netaddr *addr)
{
    ip_addr_set_zero(ip);
    IP_SET_TYPE_VAL(*ip, addr->family == AF_INET ? IPADDR_TYPE_V4 : IPADDR_TYPE_V6);
    memcpy(addr->family == AF_INET ? (void *)ip_2_ip4(ip) : (void *)ip_2_ip6(ip), addr->ip,
           netaddr_ip_len(addr->family));
}
struct netaddr netstack_netaddr(const ip_addr_t *ip, uint16_t port)
{
    struct netaddr a = {.family = IP_IS_V4_VAL(*ip) ? AF_INET : AF_INET6, .port = port};
    memcpy(a.ip, a.family == AF_INET ? (const void *)ip_2_ip4(ip) : (const void *)ip_2_ip6(ip),
           netaddr_ip_len(a.family));
    return a;
}
int netstack_source(int family, ip_addr_t *ip)
{
    unsigned i = netstack.source[family == AF_INET6];
    if (i == TAILCFG_MAX_LOCAL_ADDRS || !netif_is_up(&netstack.locals[i]))
        return -1;
    struct netif *n = &netstack.locals[i];
    if (family == AF_INET && !ip4_addr_isany_val(*netif_ip4_addr(n))) {
        ip_addr_copy_from_ip4(*ip, *netif_ip4_addr(n));
        return 0;
    }
    if (family == AF_INET6 && ip6_addr_isvalid(netif_ip6_addr_state(n, 0))) {
        ip_addr_copy_from_ip6(*ip, *netif_ip6_addr(n, 0));
        return 0;
    }
    return -1;
}
void netstack_userspace(int (*is_peer)(const struct netaddr *))
{
    netstack.is_peer = is_peer;
}
int netstack_is_peer(const struct netaddr *dst)
{
    return netstack.is_peer && netstack.is_peer(dst);
}
int netstack_local_ip(const struct netaddr *addr)
{
    struct netprefix prefix = prefix_host(addr);
    return local_interface(&prefix) != NULL;
}
struct netstack_address *netstack_address_acquire(const struct netaddr *addr)
{
    struct netaddr ip = *addr;
    ip.port = 0;
    struct netstack_address *free = NULL;
    for (unsigned i = 0; i < NETSTACK_FORWARD_ADDRESSES; i++) {
        struct netstack_address *a = &netstack_addresses[i];
        if (a->refs && netaddr_equal(&a->addr, &ip)) {
            a->refs++;
            return a;
        }
        if (!a->refs)
            free = a;
    }
    if (!free)
        return NULL;
    struct netprefix prefix = prefix_host(&ip);
    free->addr = ip;
    free->refs = 1;
    add_interface(&free->netif, &prefix);
    return free;
}
void netstack_address_release(struct netstack_address *address)
{
    if (address && !--address->refs)
        netif_remove(&address->netif);
}
#ifndef UTS_OMIT_SERVE
unsigned netstack_vip_flags(const struct netaddr *addr)
{
    struct netaddr ip = *addr;
    ip.port = 0;
    for (size_t i = 0; i < netstack_vip_span; i++)
        if (netstack_vips[i].refs && netaddr_equal(&netstack_vips[i].addr, &ip))
            return netstack_vips[i].refs;
    return 0;
}

int netstack_vip_replace(const struct netstack_vip_entry *entries, size_t count)
{
    bool changed = false;
    for (size_t i = 0; i < netstack_vip_span; i++) {
        struct netstack_address *a = &netstack_vips[i];
        if (!a->refs)
            continue;
        size_t j = 0;
        while (j < count && !netaddr_equal(&entries[j].addr, &a->addr))
            j++;
        if (j < count)
            a->refs = entries[j].flags;
        else {
            a->refs = 0;
            netif_remove(&a->netif);
            changed = true;
        }
    }
    while (netstack_vip_span && !netstack_vips[netstack_vip_span - 1].refs)
        netstack_vip_span--;
    for (size_t i = 0; i < count; i++) {
        if (netstack_vip_flags(&entries[i].addr))
            continue;
        for (size_t j = 0; j < NETMAP_VIP_MAX; j++) {
            struct netstack_address *a = &netstack_vips[j];
            if (a->refs)
                continue;
            struct netprefix prefix = prefix_host(&entries[i].addr);
            a->addr = entries[i].addr;
            a->refs = entries[i].flags;
            add_interface(&a->netif, &prefix);
            if (j == netstack_vip_span)
                netstack_vip_span++;
            changed = true;
            break;
        }
    }
    return changed;
}
#endif
int netstack_wants(const struct packet *packet)
{
    if (UTS_HAS_SERVE && netstack_vip_flags(&packet->dst))
        return packet_is_echo_request(packet) ||
            (packet->proto == PROTO_TCP && netstack_tcp_listener(&packet->dst));
    return netstack.is_peer ||
        (packet->proto == PROTO_TCP &&
         (tailcfg_service_ip(&packet->dst) || netstack_tcp_in_use(&packet->dst)));
}
void netstack_close(void)
{
    netstack_vip_replace(NULL, 0);
    (void)netstack_reconfig(NULL);
    netif_remove(&netstack.main);
    netif_remove(&netstack.service);
    loop_timer_stop(&netstack.timer);
    netstack.output = NULL;
    netstack.is_peer = NULL;
}

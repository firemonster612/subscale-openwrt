/* Divide lwIP's one heap so the packets that unblock a connection always fit. */
#include "base/bytes.h"
#include "lwip/arch.h"
#include "lwip/def.h"
#include "lwip/ip_addr.h"
#include "lwip/mem.h"
#include "lwip/opt.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"
#include "lwip/stats.h"
#include "lwip/tcp.h"
#include "lwip/tcpbase.h"
#include "lwipopts.h"
#include "netstack/netstack_conn.h"
#include "netstack/netstack_internal.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

/* mem.c charges its header and absorbs a remainder too small to split off.
 * MIN_SIZE defaults to 12 in mem.c and the absorbed remainder is aligned. */
#define HEAP_HEADER LWIP_MEM_ALIGN_SIZE(2 * sizeof(mem_size_t) + 1)
#define HEAP_TAIL (HEAP_HEADER + LWIP_MEM_ALIGN_SIZE(12) - MEM_ALIGNMENT)
#define HEAP(n) (HEAP_HEADER + LWIP_MEM_ALIGN_SIZE(n) + HEAP_TAIL)
#define PBUF(layer, n) \
    HEAP(sizeof(struct pbuf) + LWIP_MEM_ALIGN_SIZE(layer) + LWIP_MEM_ALIGN_SIZE(n))
#define TCP_SEGMENT HEAP(sizeof(struct tcp_seg))
#define SEND_SEGMENT(n) (PBUF(PBUF_TRANSPORT, n) + TCP_SEGMENT)
#define TCP_MAX_OPTIONS 40
#define FLAG_SEGMENT SEND_SEGMENT(TCP_MAX_OPTIONS)
#define RECEIVED(n) PBUF(PBUF_RAW, n)
#define OOSEQ_OVERHEAD \
    (RECEIVED(IP_HLEN_MAX + TCP_HLEN + TCP_MAX_OPTIONS) + TCP_SEGMENT + MEM_ALIGNMENT - 1)
#define NEW_PCB (HEAP(sizeof(struct tcp_pcb)) + FLAG_SEGMENT)

/* The budget, in heap bytes.
 * Control reserve: one received packet and the largest buffer lwIP builds while
 * handling it (an ICMPv6 echo reply or a split segment), freed in the same call.
 * Connection floor: each attached connection may always hold one received
 * segment and queue one send segment and its FIN. Receive share: room that send
 * data cannot take. The send share is the rest. Received data and new PCBs stop
 * at the floor, send data at the receive share, and only ACKs and other segments
 * without payload may use the control reserve. Before refusing a packet, the
 * stack frees out-of-order segments, then TIME_WAIT PCBs, then half-open ones;
 * peers resend all three. */
enum {
    NETSTACK_HEAP = MEM_SIZE,
    NETSTACK_CONTROL = RECEIVED(TAILCFG_MTU) + SEND_SEGMENT(TCP_MSS) + FLAG_SEGMENT,
    NETSTACK_FLOOR =
        NETSTACK_CONNECTIONS * (RECEIVED(TAILCFG_MTU) + SEND_SEGMENT(TCP_MSS) + FLAG_SEGMENT),
    NETSTACK_RECEIVE_SHARE = 64 * 1024,
    NETSTACK_SHARED_LIMIT = NETSTACK_HEAP - NETSTACK_CONTROL - NETSTACK_FLOOR,
    NETSTACK_SEND_LIMIT = NETSTACK_SHARED_LIMIT - NETSTACK_RECEIVE_SHARE
};
const size_t netstack_shared_heap_limit = NETSTACK_SHARED_LIMIT;
_Static_assert(NETSTACK_SEND_LIMIT > 16 * SEND_SEGMENT(TCP_MSS), "MEM_SIZE leaves no send share");
_Static_assert((size_t)TCP_WND + TCP_OOSEQ_MAX_PBUFS * OOSEQ_OVERHEAD <= NETSTACK_RECEIVE_SHARE,
               "the receive share must cover a window of out-of-order segments");
_Static_assert(!LWIP_TCP_TIMESTAMPS && !LWIP_NETIF_TX_SINGLE_PBUF,
               "send admission assumes ordinary TCP data pbufs without options");

static size_t heap_used(void)
{
    return lwip_stats.mem.used;
}
static int half_open(const struct tcp_pcb *pcb, const struct tcp_pcb_listen *listener)
{
    return pcb->state == SYN_RCVD && (!listener || pcb->listener == listener);
}
/* Abort the oldest half-open PCB of the source holding the most, found by majority vote,
 * counting only listener's when it is not NULL. No reset: the peer resends its SYN. */
static int evict_half_open(const struct tcp_pcb_listen *listener)
{
    const ip_addr_t *source = NULL;
    unsigned votes = 0;
    for (const struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        if (!half_open(pcb, listener))
            continue;
        if (!votes)
            source = &pcb->remote_ip;
        votes = !votes || ip_addr_cmp(source, &pcb->remote_ip) ? votes + 1 : votes - 1;
    }
    /* tcp_listen_input pushes new PCBs onto the front, so the last match is the oldest. */
    struct tcp_pcb *oldest = NULL;
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next)
        if (half_open(pcb, listener) && ip_addr_cmp(source, &pcb->remote_ip))
            oldest = pcb;
    if (!oldest)
        return 0;
    tcp_abandon(oldest, 0);
    return 1;
}
/* Free what a peer resends: one connection's out-of-order queue, else the oldest TIME_WAIT,
 * else a half-open connection. */
static int reclaim(void)
{
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next)
        if (pcb->ooseq) {
            tcp_free_ooseq(pcb);
            return 1;
        }
    struct tcp_pcb *oldest = NULL;
    uint32_t oldest_age = 0;
    for (struct tcp_pcb *pcb = tcp_tw_pcbs; pcb; pcb = pcb->next) {
        uint32_t age = tcp_ticks - pcb->tmr;
        if (age >= oldest_age) {
            oldest = pcb;
            oldest_age = age;
        }
    }
    if (!oldest)
        return evict_half_open(NULL);
    tcp_abort(oldest);
    return 1;
}
/* A new SYN on a listener at its backlog replaces a half-open connection there. */
static void make_room_for_syn(const struct packet *q)
{
    const struct tcp_pcb_listen *listener = netstack_tcp_listener(&q->dst);
    if (listener && listener->accepts_pending >= listener->backlog &&
        !netstack_tcp_find(tcp_active_pcbs, q))
        (void)evict_half_open(listener);
}
static int fits(size_t cost, size_t limit)
{
    while (heap_used() + cost > limit)
        if (!reclaim())
            return 0;
    return 1;
}
int netstack_budget_input(const struct packet *q, size_t n)
{
    size_t cost = RECEIVED(n);
    if (q->proto != PROTO_TCP || n < q->offset + TCP_HLEN)
        return fits(cost, NETSTACK_SHARED_LIMIT);
    if ((q->flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
        make_room_for_syn(q);
        return fits(cost + NEW_PCB, NETSTACK_SHARED_LIMIT);
    }
    const uint8_t *tcp = q->b + q->offset;
    int data = n > q->offset + (size_t)(tcp[12] >> 4) * 4u;
    if (!data && !(q->flags & TCP_FIN))
        return fits(cost, NETSTACK_HEAP);
    const struct tcp_pcb *pcb = netstack_tcp_find(tcp_active_pcbs, q);
    uint32_t seq = be32(tcp + 4);
    if (pcb && TCP_SEQ_GT(seq, pcb->rcv_nxt))
        return fits(cost + TCP_SEGMENT, NETSTACK_SHARED_LIMIT);
    if (!data)
        return fits(cost, NETSTACK_HEAP);
    if (pcb && seq == pcb->rcv_nxt && pcb->rcv_wnd == TCP_WND)
        return fits(cost, NETSTACK_HEAP - NETSTACK_CONTROL);
    return fits(cost, NETSTACK_SHARED_LIMIT);
}
int netstack_budget_pcb(void)
{
    return fits(NEW_PCB, NETSTACK_SHARED_LIMIT);
}
size_t netstack_budget_send(const struct tcp_pcb *pcb, size_t n)
{
    if (!n || pcb->snd_queuelen >= TCP_SND_QUEUELEN)
        return 0;
    /* tcp_write falls back to pcb->mss at zero. Queue at most one byte until
     * the peer opens a larger window, so the first nonzero half-window can
     * still fit the unsent tail. */
    size_t mss = LWIP_MIN(pcb->mss, pcb->snd_wnd_max / 2);
    if (!mss) {
        if (pcb->snd_queuelen)
            return 0;
        n = mss = 1;
    }
    size_t cost = SEND_SEGMENT(mss), used = heap_used();
    if (used >= NETSTACK_SEND_LIMIT || NETSTACK_SEND_LIMIT - used < cost)
        return !pcb->snd_queuelen && fits(cost, NETSTACK_HEAP - NETSTACK_CONTROL) ? LWIP_MIN(n, mss)
                                                                                  : 0;
    size_t bytes = NETSTACK_SEND_LIMIT - used, slots = TCP_SND_QUEUELEN - pcb->snd_queuelen;
    size_t append = 0;
    if (pcb->unsent) {
        const struct tcp_seg *tail = pcb->unsent;
        while (tail->next)
            tail = tail->next;
        /* tcp_write can chain a raw pbuf onto a short unsent segment first. */
        if (tail->len && tail->len < mss) {
            append = mss - tail->len;
            bytes -= PBUF(PBUF_RAW, append);
            slots--;
        }
    }
    size_t room = append + LWIP_MIN(slots, bytes / cost) * mss;
    return LWIP_MIN(n, room);
}

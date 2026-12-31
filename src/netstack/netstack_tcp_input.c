/* Inbound TCP that lwIP's own input would mishandle, settled before lwIP sees it: gVisor's
 * TIME_WAIT rule for a reused four-tuple, SYNs refused without a listener, and handshakes
 * cancelled before accept. Reads lwIP's PCB lists, which NO_SYS keeps still meanwhile. */
#include "base/bytes.h"
#include "base/netaddr.h"
#include "lwip/ip_addr.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/ip6.h"
#include "lwip/prot/tcp.h"
#include "lwip/tcp.h"
#include "lwip/tcpbase.h"
#include "netstack/netstack.h"
#include "netstack/netstack_internal.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

struct tcp_pcb *netstack_tcp_find(struct tcp_pcb *list, const struct packet *q)
{
    ip_addr_t local, remote;
    netstack_ip(&local, &q->dst);
    netstack_ip(&remote, &q->src);
    for (struct tcp_pcb *pcb = list; pcb; pcb = pcb->next)
        if (pcb->local_port == q->dst.port && pcb->remote_port == q->src.port &&
            ip_addr_cmp(&pcb->local_ip, &local) && ip_addr_cmp(&pcb->remote_ip, &remote))
            return pcb;
    return NULL;
}
void netstack_reject(const uint8_t *ip, size_t n)
{
    /* lwIP 2.2.1 has no per-packet listener bypass. NO_SYS makes detaching the
     * listen list for this SYN atomic; established PCBs and their callbacks remain. */
    struct tcp_pcb_listen *listeners = tcp_listen_pcbs.listen_pcbs;
    tcp_listen_pcbs.listen_pcbs = NULL;
    netstack_input(ip, n);
    tcp_listen_pcbs.listen_pcbs = listeners;
}
void netstack_cancel_accept(const struct netaddr *src, const struct netaddr *dst)
{
    ip_addr_t remote, local;
    netstack_ip(&remote, src);
    netstack_ip(&local, dst);
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        if (pcb->state == SYN_RCVD && pcb->local_port == dst->port &&
            pcb->remote_port == src->port && ip_addr_cmp(&pcb->local_ip, &local) &&
            ip_addr_cmp(&pcb->remote_ip, &remote)) {
            tcp_abort(pcb);
            break;
        }
    }
}
/* Match the address families and wildcard binds accepted by lwIP's tcp_input. */
static int has_listener(const struct tcp_pcb *pcb)
{
    for (const struct tcp_pcb_listen *l = tcp_listen_pcbs.listen_pcbs; l; l = l->next)
        if (l->local_port == pcb->local_port &&
            (IP_IS_ANY_TYPE_VAL(l->local_ip) ||
             (IP_ADDR_PCB_VERSION_MATCH_EXACT(l, &pcb->local_ip) &&
              (ip_addr_isany(&l->local_ip) || ip_addr_cmp(&l->local_ip, &pcb->local_ip)))))
            return 1;
    return 0;
}
/* tcp_input checks the header and checksum before looking up a PCB. Here the
 * IP length also matters because ip_input trims padding before those checks. */
static int valid_time_wait_syn(const struct packet *q)
{
    const uint8_t *ip = q->b, *tcp = ip + q->offset;
    size_t end;
    if (q->dst.family == AF_INET) {
        end = be16(ip + 2);
        if (q->offset < IP_HLEN || (be16(ip + 6) & (IP_MF | IP_OFFMASK)) ||
            packet_checksum(ip, q->offset, 0))
            return 0;
    } else {
        end = IP6_HLEN + be16(ip + 4);
        if (q->offset > IP6_HLEN && (be16(ip + IP6_HLEN + 2) & IP6_FRAG_MORE_FLAG))
            return 0;
    }
    size_t header = (size_t)(tcp[12] >> 4) * 4u;
    if (header < TCP_HLEN || end < q->offset + header)
        return 0;
    return packet_transport_ok(q, end - q->offset);
}
/* lwIP keeps TIME_WAIT for any SYN on its four-tuple, so a client reusing the port
 * can time out. gVisor (connect.go, handleTimeWaitSegments) passes a valid SYN
 * above rcv_nxt to the listener if there is one, and drops any other SYN.
 * Both ignore RSTs there. tcp_abort frees a TIME_WAIT PCB without a reset. */
int netstack_time_wait(const struct packet *q)
{
    if (q->proto != PROTO_TCP || (q->flags & (TCP_SYN | TCP_ACK | TCP_RST)) != TCP_SYN ||
        q->n < q->offset + TCP_HLEN)
        return 0;
    struct tcp_pcb *pcb = netstack_tcp_find(tcp_tw_pcbs, q);
    if (!pcb)
        return 0;
    if (!TCP_SEQ_GT(be32(q->b + q->offset + 4), pcb->rcv_nxt) || !has_listener(pcb) ||
        !valid_time_wait_syn(q))
        return 1;
    tcp_abort(pcb);
    return 0;
}

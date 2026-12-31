/* Drive lwIP TCP with crafted peer segments: heap pressure, out-of-order data and TIME_WAIT reuse. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "lwip/mem.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip4.h"
#include "lwip/stats.h"
#include "lwip/tcp.h"
#include "netstack/netstack.h"
#include "netstack/netstack_conn.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <string.h>

extern const size_t netstack_shared_heap_limit;

enum {
    MSS = TAILCFG_MTU - 40,
    WINDOW_SEGMENTS = 16,
    PEERS = NETSTACK_CONNECTIONS,
    MSS_OPTION_SIZE = 4,
    SYN_PACKET_SIZE = IP_HLEN + TCP_HLEN + MSS_OPTION_SIZE,
    PEER_ISN = 1000,
    SYN = 0x02,
    RST = 0x04,
    ACK = 0x10,
    FIN = 0x01
};
static uint8_t packet[TAILCFG_MTU], arena[4096];
static struct netmap map;
static struct netstack_conn conns[PEERS];
static unsigned accepted;
static uint16_t peer_mss = MSS, peer_window = UINT16_MAX;
/* The last segment lwIP sent to each peer port, indexed from 40000. */
static struct reply {
    uint32_t seq, ack;
    uint8_t flags, seen;
} replies[PEERS];

static void output(size_t n)
{
    struct packet q;
    CHECK(!packet_parse(&q, packet, n) && q.proto == PROTO_TCP);
    unsigned i = (unsigned)(q.dst.port - 40000);
    CHECK(i < PEERS);
    const uint8_t *tcp = packet + q.offset;
    replies[i] = (struct reply){be32(tcp + 4), be32(tcp + 8), tcp[13], 1};
}
static void ready(struct netstack_conn *c, unsigned events)
{
    (void)c;
    (void)events;
}
static struct netstack_conn *accept_conn(struct conn_listener *owner, const struct netaddr *peer)
{
    (void)owner;
    struct netstack_conn *c = &conns[peer->port - 40000];
    memset(c, 0, sizeof *c);
    c->ready = ready;
    accepted++;
    return c;
}
static void checksum_tcp(uint8_t *b, size_t n)
{
    uint8_t *t = b + IP_HLEN;
    uint8_t pseudo[12] = {100, 64, 0, 2, 100, 64, 0, 1, 0, PROTO_TCP};
    put_be16(pseudo + 10, (uint16_t)(n - IP_HLEN));
    put_be16(t + 16, 0);
    put_be16(t + 16, packet_checksum(t, n - IP_HLEN, (uint16_t)~packet_checksum(pseudo, 12, 0)));
}
static size_t build_segment(uint8_t *b, unsigned peer, uint32_t seq, uint32_t ack, uint8_t flags,
                            size_t len)
{
    size_t options = flags & SYN ? MSS_OPTION_SIZE : 0, n = IP_HLEN + TCP_HLEN + options + len;
    memset(b, 0, n);
    b[0] = 0x45;
    put_be16(b + 2, (uint16_t)n);
    b[8] = 64;
    b[9] = PROTO_TCP;
    memcpy(b + 12, "\144\100\0\2\144\100\0\1", 8);
    put_be16(b + 10, packet_checksum(b, IP_HLEN, 0));
    uint8_t *t = b + IP_HLEN;
    put_be16(t, (uint16_t)(40000 + peer));
    put_be16(t + 2, 80);
    put_be32(t + 4, seq);
    put_be32(t + 8, ack);
    t[12] = (uint8_t)((TCP_HLEN + options) / 4 << 4);
    t[13] = flags;
    put_be16(t + 14, peer_window);
    if (options) {
        t[20] = 2;
        t[21] = 4;
        put_be16(t + 22, peer_mss);
    }
    memset(t + TCP_HLEN + options, 'u', len);
    checksum_tcp(b, n);
    return n;
}
static void send_segment(unsigned peer, uint32_t seq, uint32_t ack, uint8_t flags, size_t len)
{
    static uint8_t b[TAILCFG_MTU];
    size_t n = build_segment(b, peer, seq, ack, flags, len);
    netstack_input(b, n);
    /* Send delayed ACKs now instead of waiting for lwIP's 250 ms timer. */
    tcp_fasttmr();
}
/* Complete a handshake and return lwIP's initial sequence number. */
static uint32_t handshake(unsigned peer, uint32_t isn)
{
    replies[peer].seen = 0;
    send_segment(peer, isn, 0, SYN, 0);
    CHECK(replies[peer].seen && replies[peer].flags == (SYN | ACK) && replies[peer].ack == isn + 1);
    uint32_t server = replies[peer].seq;
    send_segment(peer, isn + 1, server + 1, ACK, 0);
    return server;
}
static uint32_t data_seq(unsigned segment)
{
    return PEER_ISN + 1 + segment * MSS;
}
static void out_of_order_budget(void)
{
    uint32_t server = handshake(0, PEER_ISN);
    /* Leave 1,344 bytes below the shared limit. A full receive
     * pbuf fits the budget, but the out-of-order queue node does not. */
    void *pressure = mem_malloc(netstack_shared_heap_limit - 1344 - 16 - lwip_stats.mem.used);
    CHECK(pressure);
    replies[0].seen = 0;
    send_segment(0, data_seq(1), server + 1, ACK, MSS);
    CHECK(!replies[0].seen);
    mem_free(pressure);
    send_segment(0, data_seq(0), server + 1, ACK, MSS);
    CHECK(replies[0].ack == data_seq(1));
    send_segment(0, data_seq(1), 0, RST, 0);
    netstack_conn_close(&conns[0]);
}
/* Every segment inside the advertised window is kept while a hole precedes it. */
static void out_of_order_window(unsigned segment_size)
{
    uint32_t server = handshake(0, PEER_ISN);
    unsigned window = WINDOW_SEGMENTS * MSS;
    for (unsigned offset = segment_size; offset < window; offset += segment_size) {
        unsigned len = window - offset;
        send_segment(0, data_seq(0) + offset, server + 1, ACK,
                     len < segment_size ? len : segment_size);
    }
    send_segment(0, data_seq(0), server + 1, ACK, segment_size);
    CHECK(replies[0].ack == data_seq(WINDOW_SEGMENTS));
    send_segment(0, data_seq(WINDOW_SEGMENTS), server + 1, RST, 0);
    netstack_conn_close(&conns[0]);
}
static uint32_t enter_time_wait(unsigned peer)
{
    uint32_t server = handshake(peer, PEER_ISN);
    netstack_conn_close(&conns[peer]);
    CHECK(replies[peer].flags & FIN);
    send_segment(peer, PEER_ISN + 1, server + 2, FIN | ACK, 0);
    CHECK(replies[peer].flags == ACK && replies[peer].ack == PEER_ISN + 2);
    return server;
}
/* A SYN above the old rcv_nxt replaces a TIME_WAIT connection, as in gVisor. */
static void time_wait_reuse(void)
{
    enter_time_wait(1);
    replies[1].seen = 0;
    send_segment(1, PEER_ISN + 2, 0, SYN, 0);
    send_segment(1, PEER_ISN + 1, 0, RST, 0);
    CHECK(!replies[1].seen);
    unsigned before = accepted;
    handshake(1, PEER_ISN + 3);
    CHECK(accepted == before + 1);
    send_segment(1, PEER_ISN + 4, 0, RST, 0);
    netstack_conn_close(&conns[1]);
}
static void time_wait_expires(void)
{
    enter_time_wait(1);
    for (unsigned ms = 0; ms < 60000; ms += TCP_SLOW_INTERVAL)
        tcp_slowtmr();
    replies[1].seen = 0;
    send_segment(1, PEER_ISN + 2, 0, SYN, 0);
    CHECK(!replies[1].seen);
    /* lwIP expires TIME_WAIT on the first tick strictly past 2 * TCP_MSL. */
    tcp_slowtmr();
    handshake(1, PEER_ISN + 2);
    send_segment(1, PEER_ISN + 3, 0, RST, 0);
    netstack_conn_close(&conns[1]);
}
static void time_wait_reclaim(void)
{
    uint32_t server = enter_time_wait(1);
    tcp_slowtmr();
    enter_time_wait(2);
    tcp_slowtmr();
    send_segment(1, PEER_ISN + 1, server + 2, FIN | ACK, 0);

    /* This SYN needs some of one TIME_WAIT PCB's heap, but no more. */
    void *pressure = mem_malloc(netstack_shared_heap_limit - 512 - 16 - lwip_stats.mem.used);
    CHECK(pressure);
    handshake(3, PEER_ISN);
    mem_free(pressure);
    send_segment(3, PEER_ISN + 1, 0, RST, 0);
    netstack_conn_close(&conns[3]);

    replies[1].seen = 0;
    send_segment(1, PEER_ISN + 2, 0, SYN, 0);
    CHECK(!replies[1].seen);
    handshake(2, PEER_ISN + 2);
    send_segment(2, PEER_ISN + 3, 0, RST, 0);
    netstack_conn_close(&conns[2]);
    handshake(1, PEER_ISN + 3);
    send_segment(1, PEER_ISN + 4, 0, RST, 0);
    netstack_conn_close(&conns[1]);
}
static void time_wait_requires_listener(struct netaddr *addr, struct conn_listener *owner)
{
    uint32_t server = enter_time_wait(2);
    netstack_conn_unlisten(owner);
    replies[2].seen = 0;
    send_segment(2, PEER_ISN + 3, 0, SYN, 0);
    CHECK(!replies[2].seen);
    send_segment(2, PEER_ISN + 1, server + 2, FIN | ACK, 0);
    CHECK(replies[2].seen && replies[2].flags == ACK && replies[2].ack == PEER_ISN + 2);

    struct netaddr wildcard = {.family = addr->family, .port = addr->port};
    CHECK(!netstack_conn_listen(&wildcard, accept_conn, owner));
    handshake(2, PEER_ISN + 3);
    send_segment(2, PEER_ISN + 4, 0, RST, 0);
    netstack_conn_close(&conns[2]);
    netstack_conn_unlisten(owner);
    CHECK(!netstack_conn_listen(addr, accept_conn, owner));
}
static void time_wait_requires_valid_syn(void)
{
    uint8_t syn[SYN_PACKET_SIZE];
    enter_time_wait(2);
    size_t n = build_segment(syn, 2, PEER_ISN + 3, 0, SYN, 0);
    syn[IP_HLEN + 16] ^= 1;
    netstack_input(syn, n);
    replies[2].seen = 0;
    send_segment(2, PEER_ISN + 2, 0, SYN, 0);
    CHECK(!replies[2].seen);

    const uint8_t invalid_offsets[] = {4, 15};
    for (size_t i = 0; i < sizeof invalid_offsets; i++) {
        syn[IP_HLEN + 12] = (uint8_t)(invalid_offsets[i] << 4);
        checksum_tcp(syn, n);
        netstack_input(syn, n);
        send_segment(2, PEER_ISN + 2, 0, SYN, 0);
        CHECK(!replies[2].seen);
    }
    handshake(2, PEER_ISN + 3);
    send_segment(2, PEER_ISN + 4, 0, RST, 0);
    netstack_conn_close(&conns[2]);
}
/* Send data the peer never acknowledges and out-of-order data on every connection,
 * then fill each connection's hole: the heap must still take every hole. */
static void full_heap(unsigned peers)
{
    uint32_t server[PEERS];
    static char data[2048];
    for (unsigned i = 0; i < peers; i++)
        server[i] = handshake(i, PEER_ISN);
    for (unsigned i = 0; i < peers; i++) {
        CHECK(netstack_conn_write(&conns[i], data, sizeof data) > 0);
        while (netstack_conn_write(&conns[i], data, sizeof data) > 0) {
        }
    }
    if (peers == PEERS) {
        const struct tcp_pcb *last = conns[peers - 1].pcb;
        CHECK(last->snd_queuelen == 1);
    }
    for (unsigned i = 0; i < peers; i++)
        for (unsigned s = 1; s < WINDOW_SEGMENTS; s++)
            send_segment(i, data_seq(s), server[i] + 1, ACK, MSS);
    for (unsigned i = 0; i < peers; i++) {
        replies[i].seen = 0;
        send_segment(i, data_seq(0), server[i] + 1, ACK, MSS);
        CHECK(replies[i].seen && (int32_t)(replies[i].ack - data_seq(1)) >= 0);
    }
    for (unsigned i = 0; i < peers; i++) {
        const struct tcp_pcb *pcb = conns[i].pcb;
        uint32_t next = pcb->snd_nxt;
        CHECK(TCP_SEQ_GT(next, pcb->lastack));
        send_segment(i, replies[i].ack, next, ACK, 0);
        CHECK(pcb->lastack == next);
        send_segment(i, replies[i].ack, 0, RST, 0);
        netstack_conn_close(&conns[i]);
    }
}
int main(void)
{
    CHECK(!loop_init());
    netmap_init(&map, arena, sizeof arena);
    netstack_init(packet, output);
    const char *json = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]}}";
    netmap_apply(&map, json, strlen(json));
    CHECK(!netstack_reconfig(&map));
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, "100.64.0.1"));
    addr.port = 80;
    /* netstack keeps its listener's owner but never reads it: any object stands in for conn's. */
    static char owner_storage;
    struct conn_listener *owner = (void *)&owner_storage;
    CHECK(!netstack_conn_listen(&addr, accept_conn, owner));
    out_of_order_budget();
    out_of_order_window(MSS);
    out_of_order_window(128);
    time_wait_reuse();
    time_wait_expires();
    time_wait_reclaim();
    time_wait_requires_listener(&addr, owner);
    time_wait_requires_valid_syn();
    full_heap(16);
    peer_mss = 256;
    full_heap(PEERS);
    peer_mss = MSS;
    peer_window = 512;
    full_heap(PEERS);
    netstack_conn_unlisten(owner);
    netstack_close();
    return 0;
}

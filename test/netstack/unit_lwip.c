/* Exercise lwIP's IP input and output through an in-memory packet queue. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "echo_fixture.h"
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "tailcfg/tailcfg.h"
#include <string.h>

static const uint8_t echo4_reply[] = {
    0x45, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0xb2, 0x56,
    0x64, 0x40, 0x00, 0x01, 0x64, 0x40, 0x00, 0x02, 0x00, 0x00, 0x8b, 0xaa,
    0x12, 0x34, 0x00, 0x01, 0x62, 0x31, 0x2d, 0x65, 0x63, 0x68, 0x6f, 0x21,
};

static const uint8_t echo6_request[] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3a, 0x40, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfd, 0x7a, 0x11, 0x5c,
    0xa1, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00,
    0xa9, 0xed, 0x12, 0x34, 0x00, 0x01, 0x62, 0x31, 0x2d, 0x65, 0x63, 0x68, 0x6f, 0x21,
};

static const uint8_t echo6_reply[] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3a, 0x40, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xfd, 0x7a, 0x11, 0x5c,
    0xa1, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x81, 0x00,
    0xa8, 0xed, 0x12, 0x34, 0x00, 0x01, 0x62, 0x31, 0x2d, 0x65, 0x63, 0x68, 0x6f, 0x21,
};

static const uint8_t syn6_request[] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x18, 0x06, 0x40, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x30, 0x39, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x64,
    0x00, 0x00, 0x00, 0x00, 0x60, 0x02, 0x4d, 0x80, 0x99, 0x07, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4,
};

static struct pbuf *queue[4];
static unsigned queued;

static err_t output4(struct netif *netif, struct pbuf *p, const ip4_addr_t *dst)
{
    (void)netif;
    (void)dst;
    CHECK(queued < sizeof queue / sizeof queue[0]);
    queue[queued] = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
    CHECK(queue[queued++]);
    return ERR_OK;
}

static err_t output6(struct netif *netif, struct pbuf *p, const ip6_addr_t *dst)
{
    (void)dst;
    return output4(netif, p, NULL);
}

static err_t setup(struct netif *netif)
{
    netif->name[0] = 'b';
    netif->name[1] = '1';
    netif->mtu = TAILCFG_MTU;
    netif->output = output4;
    netif->output_ip6 = output6;
    return ERR_OK;
}

static void echo(struct netif *netif, const uint8_t *request, const uint8_t *reply, size_t len)
{
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
    CHECK(p && pbuf_take(p, request, (u16_t)len) == ERR_OK);
    CHECK(netif->input(p, netif) == ERR_OK);
    CHECK(queued == 1 && queue[0]->tot_len == len);
    uint8_t packet[TAILCFG_MTU];
    CHECK(pbuf_copy_partial(queue[0], packet, (u16_t)len, 0) == len);
    size_t header = (request[0] >> 4) == 4 ? 20 : 40;
    CHECK(!memcmp(packet + header, reply + header, len - header));
    size_t address = header == 20 ? 12 : 8;
    CHECK(!memcmp(packet + address, reply + address, header - address));
    pbuf_free(queue[0]);
    queued = 0;
}

static void ipv6_mss(struct netif *netif)
{
    ip_addr_t local;
    CHECK(ipaddr_aton("fd7a:115c:a1e0::1", &local));
    struct tcp_pcb *listener = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(listener && tcp_bind(listener, &local, 8080) == ERR_OK);
    listener = tcp_listen(listener);
    CHECK(listener);
    struct pbuf *syn = pbuf_alloc(PBUF_RAW, sizeof syn6_request, PBUF_RAM);
    CHECK(syn && pbuf_take(syn, syn6_request, sizeof syn6_request) == ERR_OK);
    CHECK(netif->input(syn, netif) == ERR_OK);
    CHECK(queued == 1 && queue[0]->tot_len == 64);
    uint8_t packet[64];
    CHECK(pbuf_copy_partial(queue[0], packet, sizeof packet, 0) == sizeof packet);
    CHECK(packet[6] == 6 && packet[53] == 0x12);
    CHECK(be16(packet + 40) == 8080 && be16(packet + 42) == 12345);
    CHECK(be32(packet + 48) == 101);
    CHECK(packet[60] == 2 && packet[61] == 4 && be16(packet + 62) == 1220);
    pbuf_free(queue[0]);
    queued = 0;
    CHECK(tcp_close(listener) == ERR_OK);
    fd_printf(1, "lwIP IPv6 SYN-ACK MSS=%u; sizeof tcp_pcb=%u tcp_pcb_listen=%u\n",
              be16(packet + 62), (unsigned)sizeof(struct tcp_pcb),
              (unsigned)sizeof(struct tcp_pcb_listen));
}

int main(void)
{
    lwip_init();
    struct netif netif = {0};
    ip4_addr_t addr, mask, gateway;
    ip6_addr_t addr6;
    CHECK(ip4addr_aton("100.64.0.1", &addr));
    CHECK(ip4addr_aton("255.255.255.255", &mask));
    ip4_addr_set_zero(&gateway);
    CHECK(netif_add(&netif, &addr, &mask, &gateway, NULL, setup, ip_input));
    CHECK(ip6addr_aton("fd7a:115c:a1e0::1", &addr6));
    netif_ip6_addr_set(&netif, 0, &addr6);
    netif_ip6_addr_set_state(&netif, 0, IP6_ADDR_PREFERRED);
    netif_set_default(&netif);
    netif_set_link_up(&netif);
    netif_set_up(&netif);
    uint32_t before = sys_now();
    CHECK((uint32_t)loop_now() - before < 100);
    echo(&netif, echo_ipv4_request, echo4_reply, sizeof echo_ipv4_request);
    echo(&netif, echo6_request, echo6_reply, sizeof echo6_request);
    ipv6_mss(&netif);
    netif_remove(&netif);
    fd_printf(1, "size struct netif: %zu bytes\n", sizeof netif);
    fd_printf(1, "size struct pbuf: %zu bytes\n", sizeof(struct pbuf));
    fd_printf(1, "size struct udp_pcb: %zu bytes\n", sizeof(struct udp_pcb));
    return 0;
}

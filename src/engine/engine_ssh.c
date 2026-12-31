/* Rewrite only SSH traffic for live tailnet listeners, without netfilter rules. */
#include "engine/engine_ssh.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include "proto/packet.h"
#include <stddef.h>
#include <stdint.h>

static uint16_t (*ssh_port)(const struct netaddr *);

void engine_ssh_hook(uint16_t (*port)(const struct netaddr *))
{
    ssh_port = port;
}
static void rewrite_port(uint8_t *tcp, size_t offset, uint16_t port)
{
    uint32_t sum = (uint16_t)~be16(tcp + 16);
    sum += (uint16_t)~be16(tcp + offset) + port;
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    put_be16(tcp + 16, (uint16_t)~sum);
    put_be16(tcp + offset, port);
}
int engine_ssh_dnat(uint8_t *ip, struct packet *q)
{
    if (!ssh_port || q->proto != PROTO_TCP || q->dst.port != 22)
        return 0;
    uint16_t port = ssh_port(&q->dst);
    if (!port)
        return 0;
    rewrite_port(ip + q->offset, 2, port);
    q->dst.port = port;
    return 1;
}
void engine_ssh_snat(uint8_t *ip, struct packet *q)
{
    if (!ssh_port || q->proto != PROTO_TCP)
        return;
    uint16_t port = ssh_port(&q->src);
    if (!port || q->src.port != port)
        return;
    rewrite_port(ip + q->offset, 0, 22);
    q->src.port = 22;
}

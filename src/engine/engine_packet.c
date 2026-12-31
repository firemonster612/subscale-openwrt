/* Build the IP packets the engine injects into TUN or sends to peers. */
#include "base/bytes.h"
#include "base/netaddr.h"
#include "engine/engine_internal.h"
#include "os/tun.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

size_t engine_build_ip(const struct engine_ip *header, const uint8_t *payload, size_t len)
{
    int family = header->family, v4 = family == AF_INET;
    uint8_t proto = header->proto;
    size_t h = packet_ip_header_len(family);
    if (len > TUN_MTU - h)
        return 0;
    uint8_t *ip = engine_ip_buffer();
    if (v4) {
        ip[0] = 0x45;
        ip[1] = 0;
        put_be16(ip + 2, (uint16_t)(h + len));
        put_be16(ip + 4, header->id);
        put_be16(ip + 6, header->frag);
        ip[8] = 64;
        ip[9] = proto;
        put_be16(ip + 10, 0);
        memcpy(ip + packet_src_offset(AF_INET), header->src, netaddr_ip_len(AF_INET));
        memcpy(ip + packet_dst_offset(AF_INET), header->dst, netaddr_ip_len(AF_INET));
        put_be16(ip + 10, packet_checksum(ip, h, 0));
    } else {
        put_be32(ip, 0x60000000u | (header->flow & 0xfffffu));
        put_be16(ip + 4, (uint16_t)len);
        ip[6] = proto;
        ip[7] = 64;
        memcpy(ip + packet_src_offset(AF_INET6), header->src, netaddr_ip_len(AF_INET6));
        memcpy(ip + packet_dst_offset(AF_INET6), header->dst, netaddr_ip_len(AF_INET6));
    }
    memmove(ip + h, payload, len);
    int fragment = v4 && (header->frag & 0x3fff); /* more fragments, or an offset */
    if (!fragment &&
        (proto == PROTO_ICMP4 || proto == PROTO_ICMP6 || proto == PROTO_UDP ||
         proto == PROTO_TCP)) {
        size_t check = 2; /* the checksum's offset in the ICMP, UDP or TCP header */
        if (proto == PROTO_UDP)
            check = 6;
        else if (proto == PROTO_TCP)
            check = 16;
        ip[h + check] = ip[h + check + 1] = 0;
        uint32_t sum = proto == PROTO_ICMP4 ? 0 : packet_pseudo_sum(ip, proto, (uint16_t)len);
        uint16_t checksum = packet_checksum(ip + h, len, sum);
        put_be16(ip + h + check, !checksum && proto == PROTO_UDP ? 65535 : checksum);
    }
    return h + len;
}

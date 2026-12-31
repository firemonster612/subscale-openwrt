/* SSH port translation preserves full IPv4/IPv6 TCP checksums and other traffic. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "engine/engine_ssh.h"
#include "proto/packet.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static uint16_t private_port(const struct netaddr *a)
{
    return a->ip[0] == 100 || a->ip[0] == 0xfd ? 40222 : 0;
}
static uint32_t pseudo(const uint8_t *ip, int family)
{
    return 20 + PROTO_TCP +
        (uint16_t)~packet_checksum(ip + (family == AF_INET ? 12 : 8), family == AF_INET ? 8 : 32,
                                   0);
}
static void check_family(int family)
{
    uint8_t ip[60] = {0}, original[60];
    size_t h = family == AF_INET ? 20 : 40;
    ip[0] = family == AF_INET ? 0x45 : 0x60;
    put_be16(ip + (family == AF_INET ? 2 : 4), (uint16_t)(family == AF_INET ? 40 : 20));
    ip[family == AF_INET ? 9 : 6] = PROTO_TCP;
    ip[family == AF_INET ? 12 : 8] = family == AF_INET ? 100 : 0xfd;
    ip[family == AF_INET ? 16 : 24] = family == AF_INET ? 100 : 0xfd;
    put_be16(ip + h, 49152);
    put_be16(ip + h + 2, 22);
    ip[h + 12] = 0x50;
    ip[h + 13] = 2;
    put_be16(ip + h + 16, packet_checksum(ip + h, 20, pseudo(ip, family)));
    if (family == AF_INET)
        put_be16(ip + 10, packet_checksum(ip, h, 0));
    memcpy(original, ip, sizeof ip);
    struct packet q;
    CHECK(!packet_parse(&q, ip, h + 20));
    engine_ssh_hook(NULL);
    CHECK(!engine_ssh_dnat(ip, &q) && !memcmp(ip, original, sizeof ip));
    engine_ssh_hook(private_port);
    CHECK(engine_ssh_dnat(ip, &q) && q.dst.port == 40222);
    CHECK(be16(ip + h + 2) == 40222);
    CHECK(!packet_checksum(ip + h, 20, pseudo(ip, family)));
    if (family == AF_INET)
        CHECK(!packet_checksum(ip, h, 0));
    put_be16(ip + h, 40222);
    put_be16(ip + h + 2, 49152);
    put_be16(ip + h + 16, 0);
    put_be16(ip + h + 16, packet_checksum(ip + h, 20, pseudo(ip, family)));
    CHECK(!packet_parse(&q, ip, h + 20));
    engine_ssh_snat(ip, &q);
    CHECK(q.src.port == 22 && be16(ip + h) == 22);
    CHECK(!packet_checksum(ip + h, 20, pseudo(ip, family)));
    /* A host sshd's source port 22 is never translated. */
    memcpy(original, ip, sizeof ip);
    engine_ssh_snat(ip, &q);
    CHECK(!memcmp(ip, original, sizeof ip));
    /* LAN destination port 22 continues to the host sshd. */
    ip[family == AF_INET ? 16 : 24] = 10;
    put_be16(ip + h + 2, 22);
    CHECK(!packet_parse(&q, ip, h + 20));
    memcpy(original, ip, sizeof ip);
    CHECK(!engine_ssh_dnat(ip, &q) && !memcmp(ip, original, sizeof ip));
}
int main(void)
{
    check_family(AF_INET);
    check_family(AF_INET6);
    return 0;
}

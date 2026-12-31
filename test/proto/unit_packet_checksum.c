/* packet_checksum and packet_copy_sum against the plain 16-bit RFC 1071 loop: every length
 * from 0 to 2000 bytes and longer ones up to 65535, unaligned starts and random starting
 * sums. packet_transport_ok against the same loop over an explicit pseudo-header. ICMP
 * echoes round-trip their ID. */
#include "../support/check.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "proto/packet.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static uint16_t reference(const uint8_t *p, size_t n, uint32_t sum)
{
    for (; n > 1; p += 2, n -= 2)
        sum += be16(p);
    if (n)
        sum += (uint32_t)*p << 8;
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    return (uint16_t)~sum;
}

/* UDP over IPv4 and ICMPv6 over IPv6 cover the pseudo-header; ICMPv4 has none. */
static void transport(int family, uint8_t proto)
{
    int v6 = family == AF_INET6;
    uint8_t ip[40 + 21] = {0};
    size_t h = v6 ? 40 : 20, len = 21, check = h + (proto == PROTO_UDP ? 6 : 2);
    for (size_t i = 8; i < sizeof ip; i++)
        ip[i] = (uint8_t)rand();
    ip[0] = v6 ? 0x60 : 0x45;
    if (v6) {
        put_be16(ip + 4, (uint16_t)len);
        ip[6] = proto;
    } else {
        put_be16(ip + 2, (uint16_t)(h + len));
        put_be16(ip + 6, 0);
        ip[9] = proto;
    }
    uint32_t sum = 0;
    if (proto != PROTO_ICMP4)
        for (size_t i = v6 ? 8 : 12; i < (v6 ? 40u : 20u); i += 2)
            sum += be16(ip + i);
    sum += proto == PROTO_ICMP4 ? 0 : proto + (uint32_t)len;
    put_be16(ip + check, 0);
    put_be16(ip + check, reference(ip + h, len, sum));
    struct packet q;
    CHECK(!packet_parse(&q, ip, h + len) && q.proto == proto);
    CHECK(packet_transport_ok(&q, len));
    ip[h + len - 1] ^= 1;
    CHECK(!packet_transport_ok(&q, len));
}

/* A request's ID comes back from its reply; a wrong length or checksum gives none. */
static void echo(void)
{
    static const uint8_t id[PACKET_ICMP_ECHO_ID_SIZE] = {1, 2, 3, 4};
    uint8_t ip[PACKET_IP4_HEADER_LEN + PACKET_ICMP_ECHO_SIZE] = {0x45},
                                       *icmp = ip + PACKET_IP4_HEADER_LEN;
    packet_icmp_echo(icmp, AF_INET, id);
    CHECK(icmp[0] == PACKET_ICMP4_ECHO_REQUEST && !packet_checksum(icmp, PACKET_ICMP_ECHO_SIZE, 0));
    icmp[0] = PACKET_ICMP4_ECHO_REPLY;
    put_be16(icmp + 2, 0);
    put_be16(icmp + 2, packet_checksum(icmp, PACKET_ICMP_ECHO_SIZE, 0));
    const uint8_t *got = packet_icmp_echo_reply(ip, sizeof ip, AF_INET);
    CHECK(got && !memcmp(got, id, sizeof id));
    CHECK(!packet_icmp_echo_reply(ip, sizeof ip - 1, AF_INET));
    icmp[7] ^= 1;
    CHECK(!packet_icmp_echo_reply(ip, sizeof ip, AF_INET));
    uint8_t v6[PACKET_ICMP_ECHO_SIZE];
    packet_icmp_echo(v6, AF_INET6, id);
    v6[0] = PACKET_ICMP6_ECHO_REPLY;
    CHECK(packet_icmp_echo_reply(v6, sizeof v6, AF_INET6) == v6 + PACKET_ICMP_ECHO_ID_OFFSET);
}

/* Both sums of n bytes at a random offset under 16, all ones in round 1 (where every word
 * carries) and zeros in round 2. packet_copy_sum copies exactly n bytes. */
static void sums(size_t n, int round)
{
    static uint8_t buf[65535 + 16], copy[65535 + 32];
    size_t start = (size_t)rand() % 16, to = (size_t)rand() % 16;
    for (size_t i = 0; i < n; i++)
        buf[start + i] = round == 1 ? 0xff : round == 2 ? 0 : (uint8_t)rand();
    /* Starting sums stay where the 32-bit reference cannot overflow. */
    uint32_t sum = round == 3 ? 0 : (uint32_t)rand() % 0xf0000000u;
    uint16_t want = reference(buf + start, n, sum);
    CHECK(packet_checksum(buf + start, n, sum) == want);
    memset(copy, 0xa5, sizeof copy);
    CHECK(packet_copy_sum(copy + to, buf + start, n, sum) == (uint16_t)~want);
    CHECK(!memcmp(copy + to, buf + start, n) && copy[to + n] == 0xa5 &&
          (!to || copy[to - 1] == 0xa5));
}

int main(void)
{
    echo();
    srand(1);
    for (size_t n = 0; n <= 2000; n++)
        for (int round = 0; round < 8; round++)
            sums(n, round);
    for (size_t n = 2001; n < 65000; n += 997)
        for (int round = 0; round < 4; round++)
            sums(n, round);
    for (size_t n = 65000; n <= 65535; n++)
        for (int round = 0; round < 4; round++)
            sums(n, round);
    for (int round = 0; round < 64; round++) {
        transport(AF_INET, PROTO_UDP);
        transport(AF_INET6, PROTO_ICMP6);
        transport(AF_INET, PROTO_ICMP4);
    }
    return 0;
}

/* TUN diagnostics and packet writes over a datagram socket. */
#define _GNU_SOURCE
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "proto/packet.h"
#include "proto/vnet.h"
#include "tun_fixture.h"
#include <poll.h>
#include <unistd.h>

static int drain_fd = -1;

int __real_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    CHECK(drain_fd >= 0 && n == 1 && fds[0].events == POLLOUT);
    CHECK(timeout > 0 && timeout <= 10);
    unsigned char packet[20];
    while (read(drain_fd, packet, sizeof packet) > 0)
        ;
    CHECK(errno == EAGAIN);
    return __real_poll(fds, n, 0);
}
WRAP_STUB(poll);

static void test_flush_backpressure(void)
{
    int packets[2];
    tun_fixture_open_vnet_tun(packets);
    unsigned char packet[20] = {0x45}, frame[VNET_HDR_LEN + sizeof packet];
    while (write(packets[1], packet, sizeof packet) == sizeof packet)
        ;
    CHECK(errno == EAGAIN);
    CHECK(tun_queue(packet, sizeof packet) == 0);
    drain_fd = packets[0];
    CHECK(tun_flush() == 0);
    drain_fd = -1;
    CHECK(read(packets[0], frame, sizeof frame) == sizeof frame);
    CHECK(!memcmp(frame + VNET_HDR_LEN, packet, sizeof packet));
    tun_close();
    close(packets[0]);
}

static void test_immediate_write_order(void)
{
    int packets[2];
    tun_fixture_open_vnet_tun(packets);
    enum {
        IPH = 20,
        UDPH = 8,
        PAYLOAD = IPH + UDPH
    };
    uint8_t packet[PAYLOAD + 1] = {0x45,      0, 0, PAYLOAD + 1, 0, 0, 0, 0,       64,
                                   PROTO_UDP, 0, 0, 192,         0, 2, 1, 192,     0,
                                   2,         2, 0, 1,           0, 2, 0, UDPH + 1};
    put_be16(packet + 10, packet_checksum(packet, IPH, 0));
    uint16_t pseudo = packet_pseudo_sum(packet, PROTO_UDP, UDPH + 1);
    for (uint8_t tag = 'a'; tag <= 'c'; tag++) {
        packet[PAYLOAD] = tag;
        put_be16(packet + IPH + 6, 0);
        put_be16(packet + IPH + 6, packet_checksum(packet + IPH, UDPH + 1, pseudo));
        if (tag != 'c')
            CHECK(tun_queue(packet, sizeof packet) == 0);
    }
    CHECK(tun_write(packet, sizeof packet) == sizeof packet);

    uint8_t frame[VNET_HDR_LEN + PAYLOAD + 2];
    CHECK(read(packets[0], frame, sizeof frame) == sizeof frame);
    CHECK(frame[1] == VNET_GSO_UDP_L4);
    CHECK(!memcmp(frame + VNET_HDR_LEN + PAYLOAD, "ab", 2));
    CHECK(read(packets[0], frame, sizeof frame) == VNET_HDR_LEN + sizeof packet);
    CHECK(frame[1] == VNET_GSO_NONE);
    CHECK(!memcmp(frame + VNET_HDR_LEN, packet, sizeof packet));
    tun_close();
    close(packets[0]);
}

int main(void)
{
    int logs[2], saved = dup(STDERR_FILENO);
    CHECK(saved >= 0 && pipe(logs) == 0 && dup2(logs[1], STDERR_FILENO) >= 0);
    close(logs[1]);
    CHECK(tun_open(NULL) == -1 && errno == ENOENT);
    CHECK(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    char text[256] = {0};
    ssize_t n = read(logs[0], text, sizeof text - 1);
    close(logs[0]);
    CHECK(n > 0);
    CHECK_STR(text, "CreateTUN(\"tailscale0\") failed; /dev/net/tun does not exist\n");

    int packets[2];
    tun_fixture_open_tun(packets, 0);
    unsigned char large[1600] = {0}, out[1500];
    CHECK(write(packets[0], large, sizeof large) == sizeof large);
    CHECK(tun_read(out, sizeof out) == -1 && errno == EMSGSIZE);
    close(packets[0]);
    tun_close();
    test_flush_backpressure();
    test_immediate_write_order();
    return 0;
}

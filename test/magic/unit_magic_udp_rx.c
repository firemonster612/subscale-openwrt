/* magicsock's UDP receive: a GRO train of datagrams sent to its own socket reaches WireGuard one
 * datagram at a time, in one read. recvmsg is wrapped (ld --wrap) to count the reads. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include <netinet/udp.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned recvmsg_calls;
ssize_t __real_recvmsg(int fd, struct msghdr *m, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *m, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *m, int flags)
{
    recvmsg_calls++;
    return __real_recvmsg(fd, m, flags);
}
WRAP_STUB(recvmsg);

static size_t got_len[64];
static uint8_t got_first[64];
static unsigned got;
static void packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    CHECK(got < 64);
    got_len[got] = n;
    got_first[got++] = p[0];
}
/* Six datagrams sent as one segmented message to magicsock's own socket arrive as one
 * GRO train and leave the receive path one at a time, the last one short. */
static void receive_train(int gro)
{
    uint16_t ports[2];
    magic_ports(ports);
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    static uint8_t train[5 * 100 + 40];
    for (size_t i = 0; i < sizeof train; i++)
        train[i] = (uint8_t)(0x40 + i / 100);
    union sockaddr_inet to;
    const struct netaddr self = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ports[0]};
    struct iovec vec = {train, sizeof train};
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(uint16_t))];
    } ctrl = {.h = {.cmsg_len = CMSG_LEN(sizeof(uint16_t)),
                    .cmsg_level = SOL_UDP,
                    .cmsg_type = UDP_SEGMENT}};
    uint16_t size = 100;
    memcpy(CMSG_DATA(&ctrl.h), &size, sizeof size);
    struct msghdr m = {.msg_name = &to,
                       .msg_namelen = netaddr_sockaddr(&self, &to),
                       .msg_iov = &vec,
                       .msg_iovlen = 1,
                       .msg_control = &ctrl,
                       .msg_controllen = sizeof ctrl};
    CHECK(sendmsg(fd, &m, 0) == (ssize_t)sizeof train);
    got = recvmsg_calls = 0;
    magic_udp_ready(&(struct loop_fd){.fd = magic_socket_fd(0)}, EPOLLIN);
    CHECK(got == 6);
    for (unsigned i = 0; i < 6; i++)
        CHECK(got_len[i] == (i < 5 ? 100u : 40u) && got_first[i] == 0x40 + i);
    /* One read for the train and one that finds the socket empty. */
    CHECK(!gro || recvmsg_calls == 2);
    close(fd);
}
int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    const struct netlink_change up = {.any_up = true};
    magic_network_change(&up);
    /* magicsock reads WireGuard packets only once it has a node key. */
    static struct netmap nm;
    static uint8_t arena[4096];
    static const char json[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]}}";
    struct node_private self_priv;
    random_bytes(self_priv.b, sizeof self_priv.b);
    netmap_fixture(&nm, arena, sizeof arena, json, sizeof json - 1);
    magic_set_config(&self_priv, &nm);
    /* Sending the train needs UDP_SEGMENT, and reading it in one call UDP_GRO; under
     * emulation either may be missing. */
    int probe = sock_udp_bind(AF_INET, 0);
    int gso = !getenv("UTS_TEST_NO_UDP_GSO") && udp_batch_gso_supported(probe);
    int gro = !udp_batch_gro_enable(probe, 1);
    close(probe);
    if (!gso)
        fd_printf(1, "SKIP magic udp rx: no UDP GSO to send the train\n");
    else if (!gro)
        fd_printf(1, "SKIP magic udp rx: no UDP GRO to read the train in one call\n");
    if (gso)
        receive_train(gro);
    magic_close();
    return gso && gro ? 0 : 77;
}

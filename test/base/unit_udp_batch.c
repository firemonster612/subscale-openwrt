/* Coalescing rules for UDP segmentation without sockets, then trains over loopback. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/udp_batch.h"
#include <netinet/udp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct udp_batch b;
static uint8_t body[UDP_BATCH_DGRAMS][1500];
static const struct netaddr v4 = {.family = AF_INET, .ip = {10, 0, 0, 1}, .port = 41641};
static const struct netaddr v4b = {.family = AF_INET, .ip = {10, 0, 0, 2}, .port = 41641};
static const struct netaddr v6 = {.family = AF_INET6, .ip = {0xfd, [15] = 1}, .port = 41641};

/* Bytes and segment count of message i, and its UDP_SEGMENT size (0 when absent). */
static size_t msg_bytes(unsigned i)
{
    size_t n = 0;
    const struct msghdr *m = &b.msgs[i].msg_hdr;
    for (size_t j = 0; j < (size_t)m->msg_iovlen; j++)
        n += m->msg_iov[j].iov_len;
    return n;
}
static unsigned segment_size(unsigned i)
{
    struct msghdr m = b.msgs[i].msg_hdr;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (!c)
        return 0;
    CHECK(c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_SEGMENT);
    uint16_t size;
    memcpy(&size, CMSG_DATA(c), sizeof size);
    CHECK(size == b.gso_size[i]);
    return size;
}
/* Add datagrams of the given sizes to one address, in a fresh batch. */
static void run(int gso, int sentinel, const struct netaddr *to, const size_t *sizes, size_t n)
{
    udp_batch_reset(&b);
    b.gso = (uint8_t)gso;
    b.sentinel = (uint8_t)sentinel;
    udp_batch_to(&b, to, n);
    for (size_t i = 0; i < n; i++)
        udp_batch_add(&b, NULL, 0, body[i], sizes[i]);
    udp_batch_end(&b);
}

static void equal_and_short_tail(void)
{
    const size_t sizes[] = {1312, 1312, 1312, 700};
    run(1, 0, &v4, sizes, 4);
    CHECK(b.n == 1 && segment_size(0) == 1312 && msg_bytes(0) == 3 * 1312 + 700);
    CHECK(b.msgs[0].msg_hdr.msg_iovlen == 4);
    CHECK(b.msgs[0].msg_hdr.msg_iov[3].iov_base == body[3]);
    /* Without offload every datagram is its own message. */
    run(0, 0, &v4, sizes, 4);
    CHECK(b.n == 4 && !segment_size(0) && !segment_size(3) && msg_bytes(3) == 700);
}
static void size_change_mid_run(void)
{
    /* A shorter datagram ends a run; a longer one starts the next. */
    const size_t sizes[] = {1312, 1312, 80, 80, 1312, 1312};
    run(1, 0, &v4, sizes, 6);
    CHECK(b.n == 3);
    CHECK(segment_size(0) == 1312 && msg_bytes(0) == 2 * 1312 + 80);
    CHECK(!segment_size(1) && msg_bytes(1) == 80);
    CHECK(segment_size(2) == 1312 && msg_bytes(2) == 2 * 1312);
}
static void payload_and_count_limits(void)
{
    size_t sizes[UDP_BATCH_DGRAMS];
    for (size_t i = 0; i < UDP_BATCH_DGRAMS; i++)
        sizes[i] = 1400;
    /* 65507 / 1400 = 46 segments fit an IPv4 message, 65527 / 1400 = 46 for IPv6. */
    run(1, 0, &v4, sizes, UDP_BATCH_DGRAMS);
    CHECK(b.n == 2 && msg_bytes(0) == 46 * 1400 && msg_bytes(1) == 2 * 1400);
    run(1, 0, &v6, sizes, UDP_BATCH_DGRAMS);
    CHECK(b.n == 2 && b.msgs[0].msg_hdr.msg_namelen == sizeof(struct sockaddr_in6));
    for (size_t i = 0; i < UDP_BATCH_DGRAMS; i++)
        sizes[i] = 100;
    /* 48 small datagrams stay under the 64-segment cap: one message. */
    run(1, 0, &v4, sizes, UDP_BATCH_DGRAMS);
    CHECK(b.n == 1 && msg_bytes(0) == 4800);
}
static void two_addresses(void)
{
    /* Each udp_batch_to starts new messages: nothing coalesces across addresses. */
    udp_batch_reset(&b);
    b.gso = 1;
    b.sentinel = 0;
    udp_batch_to(&b, &v4, 2);
    CHECK(udp_batch_add(&b, NULL, 0, body[0], 1312) == 0);
    CHECK(udp_batch_add(&b, NULL, 0, body[1], 1312) == 0);
    udp_batch_to(&b, &v4b, 1);
    CHECK(udp_batch_add(&b, NULL, 0, body[2], 1312) == 1);
    udp_batch_to(&b, &v6, 2);
    CHECK(udp_batch_add(&b, NULL, 0, body[3], 1312) == 2);
    CHECK(udp_batch_add(&b, NULL, 0, body[4], 1312) == 2);
    udp_batch_end(&b);
    CHECK(b.n == 3 && segment_size(0) == 1312 && !segment_size(1) && segment_size(2) == 1312);
    const struct sockaddr_in *a = b.msgs[1].msg_hdr.msg_name;
    CHECK(a->sin_family == AF_INET && !memcmp(&a->sin_addr, v4b.ip, 4));
    CHECK(((const struct sockaddr *)b.msgs[2].msg_hdr.msg_name)->sa_family == AF_INET6);
}
static void geneve_headers(void)
{
    /* A relay path's header is its own iovec; segments count header and body. */
    static const uint8_t head[8] = {0, 0, 0x7a, 0x12, 0, 0, 1, 0};
    udp_batch_reset(&b);
    b.gso = 1;
    b.sentinel = 0;
    udp_batch_to(&b, &v4, 2);
    udp_batch_add(&b, head, sizeof head, body[0], 1312);
    udp_batch_add(&b, head, sizeof head, body[1], 1000);
    udp_batch_end(&b);
    CHECK(b.n == 1 && segment_size(0) == 1320 && msg_bytes(0) == 2328);
    CHECK(b.msgs[0].msg_hdr.msg_iovlen == 4 && b.msgs[0].msg_hdr.msg_iov[0].iov_base == head);
}
static void never_equal_tail(void)
{
    size_t sizes[UDP_BATCH_DGRAMS];
    for (size_t i = 0; i < UDP_BATCH_DGRAMS; i++)
        sizes[i] = 1312;
    /* Below the threshold: no segmentation at all. */
    run(1, 1, &v4, sizes, UDP_BATCH_SENTINEL_MIN - 1);
    CHECK(b.n == UDP_BATCH_SENTINEL_MIN - 1 && !segment_size(0));
    /* An all-equal run gets a 1-byte tail datagram. */
    run(1, 1, &v4, sizes, UDP_BATCH_SENTINEL_MIN);
    CHECK(b.n == 1 && segment_size(0) == 1312);
    CHECK(msg_bytes(0) == UDP_BATCH_SENTINEL_MIN * 1312 + 1);
    const struct msghdr *m = &b.msgs[0].msg_hdr;
    CHECK(m->msg_iov[m->msg_iovlen - 1].iov_len == 1);
    CHECK(((const uint8_t *)m->msg_iov[m->msg_iovlen - 1].iov_base)[0] == 0x07);
    /* A shorter tail already breaks equality: no sentinel. */
    sizes[UDP_BATCH_SENTINEL_MIN - 1] = 500;
    run(1, 1, &v4, sizes, UDP_BATCH_SENTINEL_MIN);
    CHECK(b.n == 1 && msg_bytes(0) == (UDP_BATCH_SENTINEL_MIN - 1) * 1312 + 500);
}

/* A loopback socket and its address. */
static int bound(struct netaddr *at)
{
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &alen));
    *at = (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ntohs(a.sin_port)};
    return fd;
}
static void receive(int fd, size_t want_n, size_t want_size)
{
    static uint8_t train[UDP_BATCH_TRAIN];
    struct netaddr from = {0};
    size_t size = 0;
    CHECK(udp_batch_recv(fd, train, sizeof train, &from, &size, NULL) == (ssize_t)want_n);
    CHECK(size == want_size && from.family == AF_INET);
}
/* Over loopback: a segmented send arrives as one train when the receiver asked for
 * GRO, split into its datagrams otherwise. Emulators may lack either offload; then only the
 * split is checked, and this returns 77 after printing why. */
static int loopback_trains(void)
{
    struct netaddr to, from;
    int tx = bound(&from), rx = bound(&to);
    int gso = !getenv("UTS_TEST_NO_UDP_GSO") && udp_batch_gso_supported(tx);
    int gro = !udp_batch_gro_enable(rx, 1);
    const size_t sizes[] = {1312, 1312, 1312, 1312, 80};
    run(gso, 0, &to, sizes, 5);
    CHECK(udp_batch_send(tx, &b, 0) == (int)b.n);
    if (gso && gro)
        receive(rx, 4 * 1312 + 80, 1312); /* a train with a short last datagram */
    else
        for (size_t i = 0; i < 5; i++)
            receive(rx, sizes[i], sizes[i]);
    run(gso, 0, &to, sizes, 1);
    CHECK(udp_batch_send(tx, &b, 0) == 1);
    receive(rx, 1312, 1312); /* a train of one is a plain datagram */
    CHECK(!udp_batch_gro_enable(rx, 0) || !gro);
    run(gso, 0, &to, sizes, 3);
    CHECK(udp_batch_send(tx, &b, 0) == (int)b.n);
    for (size_t i = 0; i < 3; i++)
        receive(rx, 1312, 1312); /* without GRO the kernel splits the train */
    close(tx);
    close(rx);
    if (gso && gro)
        return 0;
    fd_printf(1, "SKIP udp_batch: no UDP %s on loopback, so no train arrived whole\n",
              gso ? "GRO" : "GSO");
    return 77;
}

int main(void)
{
    equal_and_short_tail();
    size_change_mid_run();
    payload_and_count_limits();
    two_addresses();
    geneve_headers();
    never_equal_tail();
    return loopback_trains();
}

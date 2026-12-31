/* Stray WireGuard and disco datagrams among a stream's packets reach their handlers in arrival
 * order, and neither drop bulk traffic nor restart the pipeline's threads. */
#define _GNU_SOURCE
#include "../proto/disco_fixture.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "pipe_fixture.h"
#include <pthread.h>
#include <string.h>
#include <unistd.h>

enum {
    UNSEEN = 1000 /* a stray's position before it arrives */
};
/* Each stray's position: how many bulk packets were delivered when its handler took it. */
static unsigned thread_starts, delivered, want, pipelined;
static unsigned handshake_at = UNSEEN, keepalive_at = UNSEEN, disco_at = UNSEEN;
static unsigned empty_at = UNSEEN;
static uint8_t train[UDP_BATCH_TRAIN];
static struct loop_fd receiver;

int __real_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*run)(void *),
                          void *arg);
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*run)(void *),
                          void *arg);
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*run)(void *),
                          void *arg)
{
    int rc = __real_pthread_create(thread, attr, run, arg);
    if (!rc)
        thread_starts++;
    return rc;
}
WRAP_STUB(pthread_create);

/* magicsock, as the pipeline sees it: the receiver socket is the peer's direct path, which the
 * pipeline borrows from the loop. */
struct loop_fd *__wrap_magic_pipe_watch(const struct netaddr *addr)
{
    (void)addr;
    return &receiver;
}
WRAP_STUB(magic_pipe_watch);
int __wrap_magic_pipe_direct(const struct wg_peer *peer, const struct netaddr *src)
{
    return peer == wg_pair_b.peers && src->port;
}
WRAP_STUB(magic_pipe_direct);
static void deliver(void *ctx, struct wg_peer *peer, uint8_t *packet, size_t n)
{
    (void)ctx;
    CHECK(peer == wg_pair_b.peers && n == PIPE_FIXTURE_BYTES);
    CHECK_INT(le32(packet + 20), delivered);
    delivered++;
}
void __wrap_magic_pipe_count(const struct netaddr *src, unsigned n, size_t bytes)
{
    CHECK(src->port && n && bytes <= n * (PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE));
}
WRAP_STUB(magic_pipe_count);
void __wrap_magic_pipe_sent(const struct magic_pipe_target *to, unsigned n, unsigned sent,
                            unsigned bytes, int error)
{
    (void)to;
    CHECK(!error && sent == n && bytes == n * (PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE));
}
WRAP_STUB(magic_pipe_sent);
static void fallback(const struct netaddr *addr, uint8_t *buf, size_t len, size_t stride)
{
    for (size_t off = 0; off < len; off += stride) {
        uint8_t *packet = buf + off;
        size_t left = len - off;
        size_t n = left < stride ? left : stride;
        if (disco_fixture_is(packet, n)) {
            CHECK_INT(disco_at, UNSEEN);
            disco_at = delivered;
        } else if (n == WG_INITIATION_SIZE && le32(packet) == WG_MSG_INITIATION) {
            CHECK_INT(handshake_at, UNSEEN);
            handshake_at = delivered;
        } else {
            CHECK(n >= WG_TRANSPORT_SIZE && le32(packet) == WG_MSG_TRANSPORT);
            CHECK(!wg_input(&wg_pair_b.wg, packet, n, pipe_fixture_endpoint(addr)));
        }
    }
}
void __wrap_magic_pipe_fallback(const struct netaddr *addr, uint8_t *buf, size_t n, size_t stride)
{
    if (!n) {
        CHECK_INT(empty_at, UNSEEN);
        empty_at = delivered;
        return;
    }
    fallback(addr, buf, n, stride);
}
WRAP_STUB(magic_pipe_fallback);
/* The stream's keepalive comes through its lanes, so it reaches WireGuard here. */
int __real_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src);
int __wrap_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src);
int __wrap_wg_lease_input(struct wg *w, const struct wg_lease *l, uint8_t *pkt, size_t n,
                          const struct wg_endpoint *src)
{
    if (n == WG_TRANSPORT_SIZE) {
        CHECK_INT(keepalive_at, UNSEEN);
        keepalive_at = delivered;
    }
    int rc = __real_wg_lease_input(w, l, pkt, n, src);
    CHECK(!rc);
    pipelined += n > WG_TRANSPORT_SIZE;
    return rc;
}
WRAP_STUB(wg_lease_input);
static void read_socket(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct netaddr from;
    size_t stride;
    ssize_t n = udp_batch_recv(f->fd, train, sizeof train, &from, &stride, NULL);
    if (n < 0) {
        CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
        return;
    }
    CHECK(n > 0 && stride > 0);
    if (!pipe_receive(&from, train, (size_t)n, stride))
        fallback(&from, train, (size_t)n, stride);
}
static int group_delivered(void)
{
    return delivered == want;
}
/* Queue group's packets on the wire, delivered or not. */
static void send_group(unsigned group, const struct magic_pipe_target *to)
{
    CHECK(pipe_fixture_send(group, to));
    CHECK(wg_lease_send_ready(&to->peer, NULL));
    want += PIPE_FIXTURE_PACKETS;
}
static void send_stray(const struct magic_pipe_target *to, const uint8_t *packet, size_t n)
{
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(&to->addr, &addr);
    CHECK_INT(sendto(to->fd, packet, n, 0, &addr.sa, len), n);
}
/* The first new train confirms the responder's pending key. An old-key packet arriving
 * after the switch must still be accepted in its place in the stream. */
static void rekey(const struct magic_pipe_target *to)
{
    enum {
        FIRST = 5,
        LAST = FIRST + 9
    };
    uint8_t old[WG_PACKET_SIZE] = {0};
    uint8_t *ip = old + WG_HEADER_SIZE;
    ip[0] = 0x45;
    put_be16(ip + 2, PIPE_FIXTURE_BYTES);
    put_le32(ip + 20, (LAST + 1) * PIPE_FIXTURE_PACKETS);
    CHECK(!wg_send(&wg_pair_a.wg, wg_pair_a.peers, old, PIPE_FIXTURE_BYTES, sizeof old));
    wg_pair_a.head = wg_pair_a.tail; /* send the old packet on the socket later */

    wg_tick(&wg_pair_a.wg, WG_REKEY_TIMEOUT + 1);
    wg_tick(&wg_pair_b.wg, WG_REKEY_TIMEOUT + 1);
    wg_start_handshake(&wg_pair_a.wg, wg_pair_a.peers->session);
    wg_pair_transfer(&wg_pair_a, &wg_pair_b);
    wg_pair_transfer(&wg_pair_b, &wg_pair_a);
    CHECK(wg_pair_a.tail == wg_pair_a.head + 1 &&
          wg_pair_a.sizes[wg_pair_a.head % 16] == WG_TRANSPORT_SIZE);
    wg_pair_a.head = wg_pair_a.tail; /* leave confirmation to the first group of data */

    for (unsigned group = FIRST; group < LAST; group++) {
        send_group(group, to);
        loop_drive_until(group_delivered, 600);
    }
    unsigned before = pipelined;
    send_group(LAST, to);
    send_stray(to, old, PIPE_FIXTURE_BYTES + WG_TRANSPORT_SIZE);
    want++;
    loop_drive_until(group_delivered, 600);
    CHECK_INT(pipelined - before, PIPE_FIXTURE_PACKETS);
}
static void stray_datagrams(void)
{
    CHECK(!loop_init());
    wg_pair_handshake();
    struct wg_cb cb = wg_pair_cb;
    cb.deliver = deliver;
    wg_pair_b.wg.cb = &cb;
    pipe_fixture_configure();
    uint8_t handshake[WG_INITIATION_SIZE];
    CHECK(wg_pair_a.sizes[0] == WG_INITIATION_SIZE && le32(wg_pair_a.wire[0]) == WG_MSG_INITIATION);
    memcpy(handshake, wg_pair_a.wire[0], sizeof handshake);
    uint8_t keepalive[WG_PACKET_SIZE];
    CHECK_INT(wg_pair_capture(keepalive, 0), WG_TRANSPORT_SIZE);
    uint8_t disco[DISCO_FIXTURE_PING_SIZE];
    size_t disco_size = disco_fixture_ping(disco);

    uint16_t port = 0;
    receiver = (struct loop_fd){
        .fd = sock_udp_open(AF_INET, 0, &port), .events = EPOLLIN, .cb = read_socket};
    int sender = sock_udp_bind(AF_INET, 0);
    CHECK(sender >= 0 && receiver.fd >= 0 && !udp_batch_gro_enable(receiver.fd, 1));
    CHECK(!loop_add(&receiver));
    struct magic_pipe_target to = {
        .fd = sender, .gso = 1, .addr = {.family = AF_INET, .port = port, .ip = {127, 0, 0, 1}}};

    send_group(0, &to);
    loop_drive_until(group_delivered, 600);
    CHECK(wg_lease_holds(receiver.fd));
    unsigned initial_starts = thread_starts;
    /* The stream's reader takes all of these before the loop hands any of them over. */
    send_group(1, &to);
    send_stray(&to, handshake, sizeof handshake);
    send_stray(&to, handshake, 0);
    send_group(2, &to);
    send_stray(&to, keepalive, WG_TRANSPORT_SIZE);
    send_group(3, &to);
    send_stray(&to, disco, disco_size);
    send_group(4, &to);
    loop_drive_until(group_delivered, 600);
    CHECK_INT(delivered, 5 * PIPE_FIXTURE_PACKETS);
    CHECK_INT(handshake_at, 2 * PIPE_FIXTURE_PACKETS);
    CHECK_INT(empty_at, 2 * PIPE_FIXTURE_PACKETS);
    CHECK_INT(keepalive_at, 3 * PIPE_FIXTURE_PACKETS);
    CHECK_INT(disco_at, 4 * PIPE_FIXTURE_PACKETS);

    rekey(&to);
    unsigned final_starts = thread_starts;
    int receiving = wg_lease_holds(receiver.fd);
    pipe_stop();
    wg_workers_close();
    wg_close(&wg_pair_a.wg);
    wg_close(&wg_pair_b.wg);
    loop_close(&receiver);
    close(sender);
    CHECK_INT(final_starts, initial_starts);
    CHECK(receiving);
}
int main(void)
{
    stray_datagrams();
    return 0;
}

/* magicsock's batched UDP over loopback: queued WireGuard packets reach each peer in
 * order with as few sendmmsg calls as the families allow, a send that segmentation
 * breaks (EIO) falls back to single datagrams, an immediate send goes after the queue, and
 * only what went out counts as sent. sendmmsg is wrapped (ld --wrap of syscall) to count
 * calls and inject the failure. unit_magic_udp_rx covers receiving.
 * Each peer's receiving socket is its netmap endpoint, and the test answers magicsock's disco
 * pings there, so the path is trusted to it as a real peer's pong trusts it. Time is virtual. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/syscall_wrap.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/sock.h"
#include "base/udp_batch.h"
#include "disco_peer_fixture.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include <errno.h>
#include <netinet/udp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include "wg/wg_bulk.h"
#if WG_CRYPTO_WORKERS
#include "bulk_send_fixture.h"
#endif

static unsigned sendmmsg_calls, segmented_msgs, fail_segmented;
static unsigned sendmmsg_prefix;
static int sendmmsg_error;
#if WG_CRYPTO_WORKERS
static unsigned helper_sendmmsg_successes;
#endif
static long test_syscall(long number, const long a[6])
{
#if WG_CRYPTO_WORKERS
    if (bulk_send_cpu_sample(number, a))
        return 0;
#endif
    if (number != SYS_sendmmsg)
        return test_syscall_real(number, a);
#if WG_CRYPTO_WORKERS
    int helper = bulk_send_hold_send((int)a[0]);
#endif
    struct mmsghdr *msgs = (struct mmsghdr *)a[1];
    unsigned n = (unsigned)a[2];
    sendmmsg_calls++;
    if (sendmmsg_prefix) {
        unsigned prefix = sendmmsg_prefix;
        sendmmsg_prefix = 0;
        CHECK(prefix < n);
        return __real_syscall(number, a[0], a[1], prefix, a[3]);
    }
    if (sendmmsg_error) {
        errno = sendmmsg_error;
        sendmmsg_error = 0;
        return -1;
    }
    for (unsigned i = 0; i < n; i++)
        if (msgs[i].msg_hdr.msg_controllen) {
            segmented_msgs++;
            if (fail_segmented) {
                /* Fail where the kernel would: at the first segmented message. */
                if (i)
                    return __real_syscall(number, a[0], a[1], i, a[3]);
                errno = EIO;
                return -1;
            }
        }
    long sent = test_syscall_real(number, a);
#if WG_CRYPTO_WORKERS
    helper_sendmmsg_successes += helper && sent > 0;
#endif
    return sent;
}

static struct netmap nm;
static uint8_t arena[16384];
static struct node_private self_priv;
static struct disco_peer peers[2];
static uint16_t peer_port[2];

/* Bytes magicsock reported each peer's path took, as magic_cb's sent. */
static size_t sent_bytes[2];
static void on_sent(const struct node_public *peer, size_t n)
{
    for (int i = 0; i < 2; i++)
        if (key_node_equal(peer, &peers[i].node))
            sent_bytes[i] += n;
}
/* Both peers, home DERP 1, each with its receiving socket as its one endpoint. */
static void apply(const char *attrs)
{
    char key[2][73], disco[2][74], json[1024];
    for (int i = 0; i < 2; i++) {
        key_node_text(key[i], &peers[i].node);
        key_disco_text(disco[i], &peers[i].disco);
    }
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"],\"CapMap\":%s},"
                   "\"Peers\":[{\"ID\":2,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Cap\":130,"
                   "\"HomeDERP\":1,\"Addresses\":[\"100.64.0.2/32\"],"
                   "\"Endpoints\":[\"127.0.0.1:%u\"]},"
                   "{\"ID\":3,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Cap\":130,"
                   "\"HomeDERP\":1,\"Addresses\":[\"100.64.0.3/32\"],"
                   "\"Endpoints\":[\"127.0.0.1:%u\"]}]}",
                   attrs, key[0], disco[0], peer_port[0], key[1], disco[1], peer_port[1]);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self_priv, &nm);
}
/* A UDP socket on loopback at *at, whose reads give up after a second. */
static int loopback_socket(struct netaddr *at)
{
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &alen));
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    *at = (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ntohs(a.sin_port)};
    return fd;
}
/* A peer's receiving socket, its endpoint in the next netmap. */
static int receiver(int peer, struct netaddr *at)
{
    int fd = loopback_socket(at);
    peer_port[peer] = at->port;
    return fd;
}
static int answered;
static void on_pong(void *ctx, const struct magic_addr *via, uint64_t latency_us)
{
    (void)ctx;
    (void)via;
    (void)latency_us;
    answered = 1;
}
static int pong_arrived(void)
{
    return answered;
}
/* The peer's next datagram on fd is a disco ping; returns it. */
static struct disco_msg ping_at(int peer, int fd)
{
    uint8_t pkt[512];
    ssize_t n = recv(fd, pkt, sizeof pkt, 0);
    struct disco_msg ping;
    CHECK(n > 0 && disco_peer_open(&peers[peer], pkt, (size_t)n, &ping));
    CHECK(ping.type == DISCO_PING);
    return ping;
}
/* Read what magicsock sent the peer at fd and the test has not: heartbeat pings only. */
static void drain_pings(int peer, int fd)
{
    uint8_t pkt[512];
    struct disco_msg ping;
    for (ssize_t n; (n = recv(fd, pkt, sizeof pkt, MSG_DONTWAIT)) > 0;)
        CHECK(disco_peer_open(&peers[peer], pkt, (size_t)n, &ping) && ping.type == DISCO_PING);
}
/* `tailscale ping` the peer, which answers on fd: its path is now trusted to fd. The peer
 * ignores heartbeat pings, before and while the loop reads the pong. */
static void trust(int peer, int fd)
{
    drain_pings(peer, fd);
    answered = 0;
    magic_ping(&peers[peer].node, 0, on_pong, NULL);
    struct disco_msg ping = ping_at(peer, fd);
    uint16_t ports[2];
    magic_ports(ports);
    const struct netaddr us = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = ports[0]};
    const struct disco_msg pong = disco_peer_pong(&ping, &us);
    uint8_t pkt[512];
    size_t n = disco_peer_seal(&peers[peer], &pong, pkt, sizeof pkt);
    union sockaddr_inet to;
    socklen_t len = netaddr_sockaddr(&us, &to);
    CHECK(sendto(fd, pkt, n, 0, &to.sa, len) == (ssize_t)n);
    loop_drive_until(pong_arrived, 1000);
    drain_pings(peer, fd);
}
/* Fill slot i with n bytes of tag i and hand it to the peer. */
static void queue(unsigned i, int peer, size_t n)
{
    uint8_t *slot = magic_tx_slot(i);
    memset(slot, (int)i, n);
    CHECK(!magic_send(&peers[peer].node, slot, n));
}
/* The next datagram on fd is tag's n bytes. */
static void expect(int fd, uint8_t tag, size_t n)
{
    uint8_t buf[2048];
    ssize_t len = recv(fd, buf, sizeof buf, 0);
    CHECK(len == (ssize_t)n);
    for (size_t i = 0; i < n; i++)
        CHECK(buf[i] == tag);
}

/* Two peers interleaved, runs with a short tail and a size change, one sendmmsg. */
static void order_and_grouping(int gso, int fd[2])
{
    static const size_t sizes[] = {1312, 1312, 1312, 1312, 600, 1312, 80, 80};
    static const int to[] = {0, 1, 0, 0, 1, 0, 0, 0};
    sendmmsg_calls = segmented_msgs = 0;
    for (unsigned i = 0; i < 8; i++)
        queue(i, to[i], sizes[i]);
    CHECK(!sendmmsg_calls);
    magic_flush();
    CHECK(sendmmsg_calls == 1);
    /* Peer 0: [0 2 3 5 6], ended by its short tail, then [7]; peer 1: [1 4]. */
    CHECK(segmented_msgs == (gso ? 2u : 0u));
    for (unsigned i = 0; i < 8; i++)
        if (!to[i])
            expect(fd[0], (uint8_t)i, sizes[i]);
    expect(fd[1], 1, sizes[1]);
    expect(fd[1], 4, sizes[4]);
}
/* A partial send followed by backpressure retries the unsent suffix in order. */
static void partial_send_would_block(int fd)
{
    queue(0, 0, 500);
    queue(1, 0, 600);
    queue(2, 0, 600);
    sendmmsg_prefix = 1;
    sendmmsg_error = EAGAIN;
    magic_flush();
    expect(fd, 0, 500);
    expect(fd, 1, 600);
    expect(fd, 2, 600);
}
/* A hard error drops the failed destination's suffix, leaving other destinations. Only the
 * datagrams that went out count as sent. */
static void partial_send_hard_error(int fd[2])
{
    memset(sent_bytes, 0, sizeof sent_bytes);
    queue(0, 0, 500);
    queue(1, 1, 600);
    queue(2, 0, 700);
    queue(3, 0, 600);
    sendmmsg_prefix = 1;
    sendmmsg_error = EMSGSIZE;
    magic_flush();
    expect(fd[0], 0, 500);
    expect(fd[1], 1, 600);
    CHECK(sent_bytes[0] == 500 && sent_bytes[1] == 600);
    uint8_t leftover;
    CHECK(recv(fd[0], &leftover, sizeof leftover, MSG_DONTWAIT) < 0 && errno == EAGAIN);
}
/* EIO on a segmented message turns segmentation off and resends singly; it stays off. */
static void segmentation_fallback(int fd)
{
    sendmmsg_calls = segmented_msgs = 0;
    fail_segmented = 1;
    for (unsigned i = 0; i < 4; i++)
        queue(i, 0, 1000);
    magic_flush();
    CHECK(sendmmsg_calls == 2 && segmented_msgs == 1);
    for (unsigned i = 0; i < 4; i++)
        expect(fd, (uint8_t)i, 1000);
    fail_segmented = 0;
    for (unsigned i = 0; i < 4; i++)
        queue(i, 0, 1000);
    magic_flush();
    CHECK(sendmmsg_calls == 3 && segmented_msgs == 1);
    for (unsigned i = 0; i < 4; i++)
        expect(fd, (uint8_t)i, 1000);
}
/* A packet outside the slots goes at once, after what is queued. */
static void immediate_after_queue(int fd)
{
    sendmmsg_calls = 0;
    queue(0, 0, 500);
    queue(1, 0, 500);
    static uint8_t now[300];
    memset(now, 0xee, sizeof now);
    CHECK(!magic_send(&peers[0].node, now, sizeof now));
    CHECK(sendmmsg_calls == 1);
    expect(fd, 0, 500);
    expect(fd, 1, 500);
    expect(fd, 0xee, sizeof now);
    magic_flush();
    CHECK(sendmmsg_calls == 1);
}
/* A queued data send can clear the path during an immediate rekey send: EHOSTUNREACH makes
 * the path bad, and only a new pong trusts it again. */
static void rekey_after_unreachable(int fd)
{
    char cur[MAGIC_ADDR_TEXT], relay[MAGIC_ADDR_TEXT];
    uint8_t handshake[148];
    memset(handshake, 1, sizeof handshake);
    queue(0, 0, 500);
    sendmmsg_error = EHOSTUNREACH;
    CHECK(!magic_send(&peers[0].node, handshake, sizeof handshake));
    magic_peer_path(&peers[0].node, cur, relay);
    CHECK(!*cur && !*relay);
    expect(fd, 1, sizeof handshake);
    trust(0, fd);
}
/* Trust lapses between two packets of one batch, the last heartbeat ping 3.5 s before
 * unanswered, so the second packet pings no candidate but adds a DERP copy. The first must
 * go out before that copy. */
static void derp_after_queue(int fd)
{
    loop_drive(MAGIC_HEARTBEAT_INTERVAL_MS);
    (void)ping_at(0, fd);
    queue(0, 0, 500);
    test_clock_skip(MAGIC_TRUST_UDP_ADDR_DURATION_MS - MAGIC_HEARTBEAT_INTERVAL_MS + 1);
    sendmmsg_calls = 0;
    queue(1, 0, 500);
    CHECK(sendmmsg_calls == 1);
    expect(fd, 0, 500);
    magic_flush();
    expect(fd, 1, 500);
    trust(0, fd);
}
/* changedActiveDiscoLocked: a new disco key keeps data on the old path, untrusted, while
 * discovery pings the candidates again under the new key. */
static void disco_change_keeps_path(int fd)
{
    disco_peer_new_disco(&peers[0]);
    apply("{}");
    queue(0, 0, 500);
    (void)ping_at(0, fd);
    magic_flush();
    expect(fd, 0, 500);
    trust(0, fd);
}
/* Reapplying an offload option forgets every peer's path. */
static void offload_change_clears_paths(const int fd[2])
{
    char cur[MAGIC_ADDR_TEXT], relay[MAGIC_ADDR_TEXT];
    for (int i = 0; i < 2; i++) {
        trust(i, fd[i]);
        magic_peer_path(&peers[i].node, cur, relay);
        CHECK(*cur);
    }
    apply("{\"disable-udp-gro\":[]}");
    for (int i = 0; i < 2; i++) {
        magic_peer_path(&peers[i].node, cur, relay);
        CHECK(!*cur && !*relay);
    }
}

#if WG_CRYPTO_WORKERS
static void bulk_lifecycle(int fd)
{
    CHECK(!setenv("UTS_LEVEL", "max", 1));
    CHECK(!setenv("UTS_CRYPTO_WORKERS", "1", 1));
    wg_workers_init();
    if (!wg_workers_enabled()) {
        magic_close();
        return;
    }
    alarm(10);
    wg_pair_handshake();
    bulk_send_main = pthread_self();
    bulk_send_cpu_ms = 1;
    CHECK(!bulk_send_seal(&peers[0].node, 1000));
    magic_flush();
    bulk_send_received(fd);
    bulk_send_cpu_ms += 32;
    bulk_send_submit(&peers[0].node, 1032);
    bulk_send_close_aborts();
    bulk_send_hold_pipeline(); /* the rebind itself joins the held send */
    magic_socket_rebind();
    CHECK(helper_sendmmsg_successes == 1);
    bulk_send_received(fd);
    CHECK(!bulk_send_seal(&peers[0].node, 1064));
    magic_flush();
    bulk_send_received(fd);
    bulk_send_cpu_ms += 32;
    sendmmsg_error = EAGAIN;
    bulk_send_submit(&peers[0].node, 1096);
    magic_tx_end();
    magic_close();
    bulk_send_received(fd);
    wg_bulk_close();
    alarm(0);
}
#endif

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    int no_gso = getenv("UTS_TEST_NO_UDP_GSO") != NULL;
    if (no_gso)
        CHECK(!setenv("TS_DEBUG_DISABLE_UDP_GSO", "true", 1));
    static const struct magic_cb cb = {.sent = on_sent};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    const struct netlink_change up = {.any_up = true};
    magic_network_change(&up);
    random_bytes(self_priv.b, sizeof self_priv.b);
    for (int i = 0; i < 2; i++)
        disco_peer_new(&peers[i]);
    struct netaddr at[2];
    int fd[2] = {receiver(0, &at[0]), receiver(1, &at[1])};
    apply("{}");
    for (int i = 0; i < 2; i++)
        trust(i, fd[i]);
    /* What this kernel offers; under emulation it may be missing, and the case that needs
     * it skips. */
    int probe = sock_udp_bind(AF_INET, 0);
    int gso = !no_gso && udp_batch_gso_supported(probe);
    close(probe);
    if (!gso)
        fd_printf(1, "SKIP magic udp: no UDP GSO for the segmentation fallback\n");

    order_and_grouping(gso, fd);
    partial_send_would_block(fd[0]);
    if (gso)
        segmentation_fallback(fd[0]);
    partial_send_hard_error(fd);
    immediate_after_queue(fd[0]);
    rekey_after_unreachable(fd[0]);
    derp_after_queue(fd[0]);
    disco_change_keeps_path(fd[0]);
    offload_change_clears_paths(fd);

    /* The debug knob keeps a new socket from segmenting. */
    CHECK(!setenv("TS_DEBUG_DISABLE_UDP_GSO", "true", 1));
    const struct netlink_change rebind = {.any_up = true, .rebind = true};
    magic_network_change(&rebind);
    trust(0, fd[0]);
    segmented_msgs = 0;
    for (unsigned i = 0; i < 4; i++)
        queue(i, 0, 1000);
    magic_flush();
    CHECK(!segmented_msgs);
    for (unsigned i = 0; i < 4; i++)
        expect(fd[0], (uint8_t)i, 1000);

#if WG_CRYPTO_WORKERS
    bulk_lifecycle(fd[0]);
#else
    magic_close();
#endif
    close(fd[0]);
    close(fd[1]);
    return gso ? 0 : 77;
}

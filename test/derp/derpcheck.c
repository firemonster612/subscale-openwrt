/* Exercise the event-loop DERP client against the harness's real Go server. */
#define _POSIX_C_SOURCE 200809L
#include "../support/memory.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/log.h"
#include "derp/derpconn.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static struct derpconn conn[DERPCONN_MAX];
static struct loop_fd input;
static struct node_public peer;
static uint8_t packet[DERPCONN_MAX_PACKET];
static unsigned received;
static int failed, stopped;
static struct loop_timer drain_timer;
static void drained(struct loop_timer *t)
{
    if (conn[0].tx_end) {
        loop_timer_set(t, 1);
        return;
    }
    fd_printf(1, "drained\n");
}
struct protocol_test {
    unsigned writes, messages;
    int write_error;
};
static int protocol_write(void *ctx, const uint8_t *p, size_t n)
{
    struct protocol_test *t = ctx;
    (void)p;
    (void)n;
    t->writes++;
    return t->write_error;
}
static void protocol_message(void *ctx, const struct derp_frame *frame)
{
    struct protocol_test *t = ctx;
    (void)frame;
    t->messages++;
}
static int protocol_checks(void)
{
    struct derp d;
    struct protocol_test t = {0};
    const struct derp_cb cb = {.write = protocol_write, .message = protocol_message};
    uint8_t storage[128], zero[128] = {0}, priv[32] = {1}, h[5] = {DERP_SERVER_KEY};
    uint8_t greeting[40] = {'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
    crypto_x25519_base(greeting + 8, priv);
    derp_init(&d, KEY_AT(struct node_private, priv), &cb, &t, storage, sizeof storage);
    put_be32(h + 1, 1025);
    if (derp_feed(&d, h, 5) != DERP_SIZE || derp_feed(&d, greeting, 40) != DERP_SIZE)
        return -1;
    derp_init(&d, KEY_AT(struct node_private, priv), &cb, &t, storage, sizeof storage);
    put_be32(h + 1, sizeof greeting);
    for (size_t i = 0; i < 5; i++)
        if (derp_feed(&d, h + i, 1))
            return -1;
    for (size_t i = 0; i < sizeof greeting; i++)
        if (derp_feed(&d, greeting + i, 1))
            return -1;
    if (t.writes != 2 || d.state != 1 ||
        derp_send(&d, KEY_AT(struct node_public, priv), NULL, 65537) != DERP_SIZE)
        return -1;
    /* Unknown frames may be 1 MiB without requiring 1 MiB of storage. */
    h[0] = 0xff;
    put_be32(h + 1, DERP_MAX_FRAME);
    if (derp_feed(&d, h, 5))
        return -1;
    for (size_t i = 0; i < DERP_MAX_FRAME / sizeof storage; i++)
        if (derp_feed(&d, zero, sizeof zero))
            return -1;
    h[0] = DERP_KEEP_ALIVE;
    put_be32(h + 1, 0);
    if (derp_feed(&d, h, 5) || t.messages != 1)
        return -1;
    h[0] = DERP_PEER_GONE;
    put_be32(h + 1, 31);
    if (derp_feed(&d, h, 5) || derp_feed(&d, zero, 31) || t.messages != 1)
        return -1;
    h[0] = DERP_HEALTH;
    put_be32(h + 1, DERP_MAX_FRAME + 1);
    if (derp_feed(&d, h, 5) != DERP_SIZE)
        return -1;
    derp_init(&d, KEY_AT(struct node_private, priv), &cb, &t, storage, sizeof storage);
    h[0] = DERP_SERVER_KEY;
    put_be32(h + 1, sizeof greeting);
    if (derp_feed(&d, h, 5) || derp_feed(&d, greeting, sizeof greeting))
        return -1;
    h[0] = DERP_SERVER_INFO;
    put_be32(h + 1, 40);
    if (derp_feed(&d, h, 5) || derp_feed(&d, zero, 40) != DERP_AUTH)
        return -1;
    derp_init(&d, KEY_AT(struct node_private, priv), &cb, &t, storage, sizeof storage);
    h[0] = DERP_SERVER_KEY;
    put_be32(h + 1, sizeof greeting);
    t.write_error = 1;
    if (derp_feed(&d, h, 5) || derp_feed(&d, greeting, sizeof greeting) != DERP_IO)
        return -1;
    derp_destroy(&d);
    return 0;
}
static void state(void *ctx, int connected, struct derpconn_error error)
{
    unsigned i = (unsigned)(uintptr_t)ctx;
    fd_printf(1, "state %u %d %d\n", i, connected, derpconn_error_code(error));
    if (!connected && derpconn_error_is_set(error)) {
        /* The harness expects the server to close only the first connection. */
        if (i)
            failed = 1;
    }
}
static void got_packet(void *ctx, const struct node_public *src, const uint8_t *p, size_t n)
{
    if ((uintptr_t)ctx || !key_node_equal(src, &peer))
        failed = 1;
    for (size_t i = 0; i < n; i++)
        if (p[i] != (uint8_t)(received + i * 17))
            failed = 1;
    fd_printf(1, "packet %u %u\n", received++, (unsigned)n);
}
static void gone(void *ctx, const struct node_public *pub, uint8_t reason)
{
    (void)ctx;
    if (!key_node_equal(pub, &peer))
        failed = 1;
    fd_printf(1, "gone %u\n", reason);
}
static void health(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    fd_printf(1, "health %u ", (unsigned)n);
    write_all(1, p, n);
    write_all(1, "\n", 1);
}
static void restarting(void *ctx, uint32_t reconnect, uint32_t try_for)
{
    (void)ctx;
    fd_printf(1, "restarting %u %u\n", reconnect, try_for);
}
static void message(void *ctx, const struct derp_frame *frame)
{
    (void)ctx;
    unsigned type = frame->type;
    if (type == DERP_PONG) {
        if (!frame->pong || memcmp(frame->pong, "client!!", 8))
            failed = 1;
        fd_printf(1, "pong\n");
    }
    if (type == DERP_PEER_PRESENT)
        fd_printf(1, "present %u\n", (unsigned)frame->len);
    if (type == DERP_KEEP_ALIVE)
        fd_printf(1, "keepalive\n");
}
/* Commands are fixed one-byte operations, except 's' plus a 4-byte length. */
static void command(struct loop_fd *f, uint32_t events)
{
    (void)events;
    uint8_t op;
    if (read(f->fd, &op, 1) != 1) {
        failed = 1;
        loop_stop();
        return;
    }
    int rc = 0;
    if (op == 'q') {
        stopped = 1;
        loop_stop();
        return;
    }
    if (op == 'd') {
        fd_printf(1, "dropped %u\n", conn[0].derp.dropped_packets);
        return;
    }
    if (op == 'b') {
        int size = 4096;
        if (setsockopt(conn[0].stream.fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size))
            rc = -1;
        unsigned count;
        for (count = 0; !rc && count < 100000; count++)
            rc = derpconn_send(&conn[0], &peer, packet, sizeof packet);
        if (!rc || errno != EAGAIN) {
            failed = 1;
            loop_stop();
            return;
        }
        if (conn[0].tx_end - conn[0].tx_start > 2048)
            failed = 1;
        for (unsigned i = 0; i < 100; i++) {
            size_t pending = conn[0].tx_end - conn[0].tx_start;
            rc = derpconn_send(&conn[0], &peer, packet, sizeof packet);
            if (rc && (errno != EAGAIN || conn[0].tx_end - conn[0].tx_start > pending))
                failed = 1;
        }
        /* A server ping now: its pong cannot queue, so it is dropped, not the connection. */
        static const uint8_t ping[13] = {DERP_PING, 0,   0,   0,   8,   's', 't',
                                         'a',       'l', 'l', 'e', 'd', '!'};
        size_t pending = conn[0].tx_end - conn[0].tx_start;
        if (!pending || derp_feed(&conn[0].derp, ping, sizeof ping) ||
            conn[0].tx_end - conn[0].tx_start != pending)
            failed = 1;
        drain_timer.cb = drained;
        loop_timer_set(&drain_timer, 1);
        fd_printf(1, "backpressure\n");
        return;
    }
    if (op == 'p')
        rc = derpconn_ping(&conn[0], (const uint8_t *)"client!!");
    else if (op == 'h')
        rc = derpconn_note_preferred(&conn[0], 1);
    else if (op == 's') {
        uint8_t len[4];
        size_t used = 0;
        while (used < 4) {
            ssize_t n = read(f->fd, len + used, 4 - used);
            if (n <= 0) {
                failed = 1;
                loop_stop();
                return;
            }
            used += (size_t)n;
        }
        size_t n = (size_t)len[0] << 24 | (size_t)len[1] << 16 | (size_t)len[2] << 8 | len[3];
        if (n > sizeof packet) {
            failed = 1;
            loop_stop();
            return;
        }
        static unsigned sent;
        for (size_t i = 0; i < n; i++)
            packet[i] = (uint8_t)(sent + i * 17);
        rc = derpconn_send(&conn[0], &peer, packet, n);
        sent++;
    }
    if (rc) {
        log_printf("derpcheck command=%c errno=%d", op, errno);
        failed = 1;
        loop_stop();
    } else
        fd_printf(1, "sent %c\n", op);
}
static void metrics(void)
{
    (void)test_memory_report();
    log_printf("derpcheck sizeof_conn=%u tls_rx=%u tx=%u frame=%u", (unsigned)sizeof conn[0],
               (unsigned)sizeof conn[0].tls_buffer, (unsigned)sizeof conn[0].tx_buffer,
               (unsigned)sizeof conn[0].frame_buffer);
}
int main(int argc, char **argv)
{
    if (protocol_checks())
        return 1;
    if (argc != 6 || hex_decode(peer.b, argv[5], 64))
        return 2;
    signal(SIGPIPE, SIG_IGN);
    alarm(45);
    if (loop_init() || resolve_init(NULL, NULL))
        return 3;
    static const struct derpconn_cb callbacks = {.packet = got_packet,
                                                 .peer_gone = gone,
                                                 .state = state,
                                                 .health = health,
                                                 .restarting = restarting,
                                                 .message = message};
    struct derp_node node = {.hostname = "front.example.test",
                             .ipv4 = "127.0.0.1",
                             .ipv6 = "none",
                             .port = (uint16_t)atoi(argv[1]),
                             .roots = argv[2],
                             .certname = argv[3],
                             .insecure_for_tests = !strcmp(argv[4], "insecure")};
    if (!strcmp(argv[4], "plain")) {
        node.plain_http = 1;
        node.hostname = "127.0.0.1";
    }
    if (!strcmp(argv[4], "dns")) {
        node.hostname = "localhost";
        node.ipv4 = "";
        node.ipv6 = "";
    }
    if (!strcmp(argv[4], "ipv6")) {
        node.hostname = "localhost";
        node.ipv4 = "none";
        node.ipv6 = "::1";
    }
    if (!*node.certname)
        node.certname = NULL;
    node.stun_only = 1;
    struct node_private unused_key = {{1}};
    if (derpconn_start(&conn[0], &node, &unused_key, &callbacks, NULL) != -1 || errno != EINVAL)
        return 4;
    node.stun_only = 0;
    for (unsigned i = 0; i < DERPCONN_MAX; i++) {
        struct node_private priv;
        for (unsigned j = 0; j < 32; j++)
            priv.b[j] = (uint8_t)(j + 65 + i * 32);
        if (derpconn_start(&conn[i], &node, &priv, &callbacks, (void *)(uintptr_t)i))
            return 4;
    }
    input = (struct loop_fd){.fd = 0, .events = EPOLLIN, .cb = command};
    if (loop_add(&input))
        return 5;
    int rc = loop_run();
    for (unsigned i = 0; i < DERPCONN_MAX; i++)
        derpconn_close(&conn[i]);
    metrics();
    return rc || failed || !stopped ? 6 : 0;
}

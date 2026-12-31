/* A DERP connection's lifecycle over loopback, in plain-HTTP mode and against a TLS server:
 * the dial race across families, which socket becomes the stream, the error each failure
 * reports through the state callback, and a close from inside its own packet callback. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "crypto/crypto.h"
#include "derp/derpconn.h"
#include "derp_server_fixture.h"
#include "proto/derp.h"
#include "proto/tls.h"
#include <errno.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char ipv6_loopback[] = "::1";
static struct derpconn conn;
static const struct node_private client_key = {{1}};
static int states, last_connected;
static struct derpconn_error last_error;
/* What the packet callback does to its own connection on the first packet: nothing, close it,
 * or close it and start it again towards restart_node, keeping start's errno (0 for success). */
enum packet_action {
    KEEP,
    CLOSE,
    RESTART
};
static enum packet_action packet_action;
static struct derp_node restart_node;
static int packets, restart_errno;
/* Set, the TLS layer refuses every write, as it does once closed. */
static int refuse_tls_writes;

int __real_tls_write(struct tls_conn *c, const uint8_t *p, size_t n);
int __wrap_tls_write(struct tls_conn *c, const uint8_t *p, size_t n)
{
    return refuse_tls_writes ? TLS_PROTOCOL : __real_tls_write(c, p, n);
}
WRAP_STUB(tls_write);

static int stall_client_writes;
ssize_t __real_send(int fd, const void *buf, size_t count, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t count, int flags)
{
    if (stall_client_writes) {
        test_clock_skip(1); /* epoll still sees the socket as writable */
        errno = EAGAIN;
        return -1;
    }
    return __real_send(fd, buf, count, flags);
}
WRAP_STUB(send);

static void on_state(void *ctx, int connected, struct derpconn_error error)
{
    (void)ctx;
    states++;
    last_connected = connected;
    last_error = error;
}
static void on_packet(void *ctx, const struct node_public *src, const uint8_t *p, size_t n);
static const struct derpconn_cb cb = {.packet = on_packet, .state = on_state};
static void on_packet(void *ctx, const struct node_public *src, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)src;
    (void)p;
    (void)n;
    if (packets++ || packet_action == KEEP)
        return;
    states = 0;
    derpconn_close(&conn);
    if (packet_action == RESTART)
        restart_errno = derpconn_start(&conn, &restart_node, &client_key, &cb, NULL) ? errno : 0;
}
static int packet_seen(void)
{
    return packets > 0;
}
static int closed(void)
{
    return states > 0;
}
static int connected(void)
{
    return states > 0 && last_connected;
}

/* One port with a TCP socket for each family: listening on the families in listen_mask (bit 0
 * IPv4, bit 1 IPv6), bound but refusing connections on the others. Without IPv6, bind
 * only IPv4 and leave fds[1] negative. */
static uint16_t ports(int fds[2], unsigned listen_mask)
{
    const int type = SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC;
    for (int attempt = 0; attempt < 32; attempt++) {
        struct netaddr v6 = listener_loopback(AF_INET6), v4 = listener_loopback(AF_INET);
        fds[1] = listener_bind(&v6, type);
        v4.port = v6.port;
        fds[0] = listener_bind(&v4, type);
        if (fds[0] >= 0) {
            CHECK(!(listen_mask & 1) || !listen(fds[0], 1));
            CHECK(fds[1] < 0 || !(listen_mask & 2) || !listen(fds[1], 1));
            return v4.port;
        }
        if (fds[1] < 0)
            break;
        close(fds[1]);
    }
    CHECK(!"a free loopback port");
    return 0;
}
static void close_ports(const int fds[2])
{
    close(fds[0]);
    if (fds[1] >= 0)
        close(fds[1]);
}
static void start_node(const struct derp_node *node)
{
    states = 0;
    CHECK(!derpconn_start(&conn, node, &client_key, &cb, NULL));
}
static void start(uint16_t port, const char *ipv6)
{
    struct derp_node node = {
        .hostname = "derp.test", .ipv4 = "127.0.0.1", .ipv6 = ipv6, .port = port, .plain_http = 1};
    start_node(&node);
}

/* With both families refusing (IPv4 alone without IPv6), the connection reports the system
 * error and can start again. */
static void test_both_refused(uint16_t port, const char *ipv6)
{
    start(port, ipv6);
    loop_drive_until(closed, 2000);
    CHECK_INT(states, 1);
    CHECK_INT(last_connected, 0);
    CHECK(derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), ECONNREFUSED);
    start(port, ipv6);
    loop_drive_until(closed, 2000);
    CHECK(derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), ECONNREFUSED);
}

/* The IPv6 dial wins while IPv4 refuses: its socket becomes the stream that carries the
 * upgrade, and an HTTP reply other than 101 is a DERP protocol error. */
static void test_ipv6_wins(int listener, uint16_t port)
{
    start(port, ipv6_loopback);
    char request[512], expected[128];
    int fd = derp_server_accept_upgrade(listener, request, sizeof request);
    fmt(expected, sizeof expected, "GET /derp HTTP/1.1\r\nHost: derp.test:%u\r\n", port);
    CHECK(!strncmp(request, expected, strlen(expected)));
    struct netaddr local;
    CHECK(!derpconn_local_address(&conn, &local));
    CHECK_INT(local.family, AF_INET6);
    CHECK_INT(states, 0);
    static const char reply[] = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
    CHECK_INT(write(fd, reply, sizeof reply - 1), sizeof reply - 1);
    loop_drive_until(closed, 2000);
    CHECK_INT(last_connected, 0);
    CHECK(!derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), DERP_PROTOCOL);
    close(fd);
}

/* A node served over TLS on port, by a server whose certificate is not checked. */
static struct derp_node tls_node(uint16_t port, const char *ipv6)
{
    return (struct derp_node){.hostname = "derp.test",
                              .ipv4 = "127.0.0.1",
                              .ipv6 = ipv6,
                              .port = port,
                              .insecure_for_tests = 1};
}
/* TS_DEBUG_USE_DERP_HTTP dials a TLS node over plain HTTP. The IPv4 dial wins while IPv6
 * refuses; a server that hangs up reports a connection reset. TS_DEBUG_DERP_WS_CLIENT is set
 * too, as Headscale's suite sets both, and the upgrade stays DERP's own. */
static void test_debug_derp_over_http(int listener, uint16_t port, const char *ipv6)
{
    CHECK(!setenv("TS_DEBUG_USE_DERP_HTTP", "true", 1));
    CHECK(!setenv("TS_DEBUG_DERP_WS_CLIENT", "true", 1));
    struct derp_node node = tls_node(port, ipv6);
    start_node(&node);
    char request[512];
    int fd = derp_server_accept_upgrade(listener, request, sizeof request);
    CHECK(strstr(request, "\r\nUpgrade: DERP\r\n\r\n"));
    CHECK(!unsetenv("TS_DEBUG_DERP_WS_CLIENT"));
    CHECK(!unsetenv("TS_DEBUG_USE_DERP_HTTP"));
    struct netaddr local;
    CHECK(!derpconn_local_address(&conn, &local));
    CHECK_INT(local.family, AF_INET);
    close(fd);
    loop_drive_until(closed, 2000);
    CHECK_INT(last_connected, 0);
    CHECK(derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), ECONNRESET);
}

/* With IPv6 out of addresses, the first IPv4 address refused after connecting and the next
 * failing inside connect, the dial reports the refusal it was handed, not the later error.
 * Both addresses are IPv4, so this needs no IPv6 loopback. */
static void test_last_address_fails_at_once(uint16_t port)
{
    char dir[SCRATCH_PATH_MAX], hosts[SCRATCH_PATH_MAX];
    scratch_unused_file(dir, hosts, sizeof hosts, "derpconn-hosts");
    /* TCP refuses a multicast destination inside connect, with ENETUNREACH. */
    write_file(hosts, "127.0.0.1 derp.test\n224.0.0.1 derp.test\n");
    resolve_set_paths(NULL, hosts);
    struct derp_node node = {.hostname = "derp.test", .port = port, .plain_http = 1};
    start_node(&node);
    loop_drive_until(closed, 2000);
    resolve_set_paths(NULL, NULL);
    scratch_remove(dir);
    CHECK_INT(states, 1);
    CHECK(derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), ECONNREFUSED);
}

/* A TLS 1.2 server on fd with a throwaway self-signed certificate, its handshake finished.
 * TLS 1.2 ends with the server's Finished, so what it writes next shares the client's read
 * of that Finished. */
static SSL *tls_accept(int fd)
{
    SSL_CTX *ctx = tls_context_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509 *cert = X509_new();
    CHECK(ctx && key && cert);
    CHECK(X509_set_pubkey(cert, key) && X509_gmtime_adj(X509_getm_notBefore(cert), -60) &&
          X509_gmtime_adj(X509_getm_notAfter(cert), 3600) &&
          X509_set_issuer_name(cert, X509_get_subject_name(cert)) &&
          X509_sign(cert, key, EVP_sha256()));
    CHECK(SSL_CTX_use_certificate(ctx, cert) && SSL_CTX_use_PrivateKey(ctx, key) &&
          SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION));
    SSL *server = SSL_new(ctx);
    CHECK(server && SSL_set_fd(server, fd));
    SSL_CTX_free(ctx);
    X509_free(cert);
    EVP_PKEY_free(key);
    SSL_set_accept_state(server);
    int rc;
    for (uint64_t start = loop_now(); (rc = SSL_accept(server)) != 1; loop_drive(1)) {
        CHECK(SSL_get_error(server, rc) == SSL_ERROR_WANT_READ);
        CHECK(loop_now() - start < DERP_SERVER_STEP_MS);
    }
    return server;
}

static void test_probe_finishes_after_flush(int listener, uint16_t port)
{
    static const struct derpconn_cb probe = {.state = on_state, .probe = 1};
    const struct derp_node node = {.hostname = "derp.test",
                                   .ipv4 = "127.0.0.1",
                                   .ipv6 = "none",
                                   .port = port,
                                   .plain_http = 1};
    states = 0;
    CHECK(!derpconn_start(&conn, &node, &client_key, &probe, NULL));
    char request[512];
    int fd = derp_server_accept_upgrade(listener, request, sizeof request);
    uint8_t out[DERP_SERVER_REPLY_MAX];
    size_t n = derp_server_upgrade_reply(out, &client_key);
    stall_client_writes = 1;
    CHECK_INT(write(fd, out, n), n);
    CHECK(!shutdown(fd, SHUT_WR));
    loop_drive(10);
    CHECK_INT(states, 0);
    stall_client_writes = 0;
    loop_drive_until(connected, DERP_SERVER_STEP_MS);
    CHECK_INT(states, 1);
    close(fd);
}

static int client_infos;
static void on_client_info_sent(void *ctx)
{
    (void)ctx;
    client_infos++;
}
static int client_info_seen(void)
{
    return client_infos > 0;
}
/* derphttp.Connect returns once ClientInfo has flushed, before ServerInfo arrives:
 * client_info_sent fires then, and only once for the connection. */
static void test_client_info_sent_before_server_info(int listener, uint16_t port)
{
    static const struct derpconn_cb notify = {.state = on_state,
                                              .client_info_sent = on_client_info_sent};
    const struct derp_node node = {.hostname = "derp.test",
                                   .ipv4 = "127.0.0.1",
                                   .ipv6 = "none",
                                   .port = port,
                                   .plain_http = 1};
    states = 0;
    client_infos = 0;
    CHECK(!derpconn_start(&conn, &node, &client_key, &notify, NULL));
    char request[512];
    int fd = derp_server_accept_upgrade(listener, request, sizeof request);
    uint8_t out[DERP_SERVER_REPLY_MAX];
    size_t n = derp_server_upgrade_reply(out, &client_key);
    stall_client_writes = 1;
    CHECK_INT(write(fd, out, DERP_SERVER_KEY_END), DERP_SERVER_KEY_END);
    loop_drive(10);
    CHECK_INT(client_infos, 0);
    stall_client_writes = 0;
    loop_drive_until(client_info_seen, DERP_SERVER_STEP_MS);
    /* The whole frame, not only its header, is already sent: read it without the loop. */
    uint8_t info[512];
    ssize_t got = recv(fd, info, sizeof info, MSG_DONTWAIT);
    CHECK(got >= DERP_FRAME_HEADER);
    CHECK_INT(info[0], DERP_CLIENT_INFO);
    CHECK(got == (ssize_t)(DERP_FRAME_HEADER + be32(info + 1)));
    CHECK_INT(states, 0);
    CHECK_INT(write(fd, out + DERP_SERVER_KEY_END, n - DERP_SERVER_KEY_END),
              n - DERP_SERVER_KEY_END);
    loop_drive_until(connected, DERP_SERVER_STEP_MS);
    CHECK_INT(client_infos, 1);
    derpconn_close(&conn);
    close(fd);
}

/* Frames that arrive with the end of the TLS handshake, before the upgrade request, are a
 * protocol error on that connection. */
static void test_frames_before_upgrade(int listener, uint16_t port, const char *ipv6)
{
    struct derp_node node = tls_node(port, ipv6);
    start_node(&node);
    int fd = derp_server_accept(listener);
    SSL *server = tls_accept(fd);
    uint8_t frames[128];
    size_t n = derp_server_hello(frames, &client_key);
    CHECK_INT(SSL_write(server, frames, (int)n), n);
    loop_drive_until(closed, 2000);
    CHECK_INT(states, 1);
    CHECK_INT(last_connected, 0);
    CHECK(!derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), DERP_PROTOCOL);
    SSL_free(server);
    close(fd);
}

/* A connection through a TLS 1.2 server on listener: the upgrade request read, the 101 and the
 * server's first frames written. Returns the server's stream once the client is connected. */
static SSL *connect_tls(int listener, uint16_t port, const char *ipv6, int *fd)
{
    struct derp_node node = tls_node(port, ipv6);
    start_node(&node);
    *fd = derp_server_accept(listener);
    SSL *server = tls_accept(*fd);
    char request[512];
    size_t got = 0;
    for (uint64_t start = loop_now(); got < 4 || memcmp(request + got - 4, "\r\n\r\n", 4);) {
        CHECK(got < sizeof request);
        int n = SSL_read(server, request + got, 1);
        if (n == 1) {
            got++;
            continue;
        }
        CHECK(SSL_get_error(server, n) == SSL_ERROR_WANT_READ);
        CHECK(loop_now() - start < DERP_SERVER_STEP_MS);
        loop_drive(1);
    }
    uint8_t out[DERP_SERVER_REPLY_MAX];
    size_t n = derp_server_upgrade_reply(out, &client_key);
    CHECK_INT(SSL_write(server, out, (int)n), n);
    loop_drive_until(connected, 2000);
    return server;
}
static void produce(void *ctx, uint8_t *out, size_t n, size_t offset)
{
    (void)ctx;
    (void)offset;
    if (out)
        memset(out, 0x5a, n);
}

/* A large packet the TLS layer refuses to write is a protocol error, not an errno. */
static void test_large_send_refused_by_tls(int listener, uint16_t port, const char *ipv6)
{
    int fd;
    SSL *server = connect_tls(listener, port, ipv6, &fd);
    refuse_tls_writes = 1;
    states = 0;
    static const struct node_public peer = {{3}};
    CHECK_INT(derpconn_send_large(&conn, &peer, 4096, produce, NULL), -1);
    refuse_tls_writes = 0;
    CHECK_INT(states, 1);
    CHECK_INT(last_connected, 0);
    CHECK(!derpconn_error_is_system(last_error));
    CHECK_INT(derpconn_error_code(last_error), TLS_PROTOCOL);
    SSL_free(server);
    close(fd);
}

/* The packet callback closes its own connection, or closes and restarts it, while a Ping waits
 * behind the packet in the same TLS record. No callback follows the close, the Ping gets no
 * Pong, and a start inside the callback is refused until the feed has returned. */
static void test_close_in_callback(int listener, uint16_t port, const char *ipv6,
                                   enum packet_action action)
{
    int fd, other[2];
    SSL *server = connect_tls(listener, port, ipv6, &fd);
    uint8_t in[256];
    while (SSL_read(server, in, sizeof in) > 0) {
    } /* ClientInfo */
    restart_node = tls_node(ports(other, 1), ipv6);
    /* A RecvPacket (the source key, then 16 bytes of packet), then a Ping. */
    enum {
        RECV_LEN = DERP_KEY_SIZE + 16
    };
    uint8_t frames[2 * DERP_FRAME_HEADER + RECV_LEN + DERP_PING_SIZE] = {0};
    uint8_t *recv = derp_server_frame(frames, DERP_RECV_PACKET, RECV_LEN);
    memset(recv, 4, RECV_LEN);
    derp_server_frame(recv + RECV_LEN, DERP_PING, DERP_PING_SIZE);
    packet_action = action;
    packets = 0;
    restart_errno = -1;
    CHECK_INT(SSL_write(server, frames, sizeof frames), sizeof frames);
    loop_drive_until(packet_seen, 2000);
    loop_drive(20);
    packet_action = KEEP;
    CHECK_INT(packets, 1);
    CHECK_INT(states, 0);
    CHECK(SSL_read(server, in, sizeof in) <= 0);
    CHECK(!derpconn_busy(&conn));
    if (action == RESTART) {
        CHECK_INT(restart_errno, EBUSY);
        CHECK(!derpconn_start(&conn, &restart_node, &client_key, &cb, NULL));
        close(derp_server_accept(other[0]));
        CHECK_INT(states, 0);
        derpconn_close(&conn);
    }
    close_ports(other);
    SSL_free(server);
    close(fd);
}

/* Every case runs over IPv4 loopback, with IPv6 as the refusing contender when the machine has
 * it; only the IPv6 dial win needs it. Exits 77 when a case was skipped. */
int main(void)
{
    CHECK(!loop_init());
    int fds[2];
    uint16_t port = ports(fds, 0);
    const char *ipv6 = fds[1] >= 0 ? ipv6_loopback : NULL;
    test_both_refused(port, ipv6);
    test_last_address_fails_at_once(port);
    close_ports(fds);
    if (ipv6) {
        port = ports(fds, 2);
        CHECK(fds[1] >= 0);
        test_ipv6_wins(fds[1], port);
        close_ports(fds);
    } else {
        fd_printf(1, "SKIP derpconn: no IPv6 loopback to race against\n");
    }
    port = ports(fds, 1);
    test_debug_derp_over_http(fds[0], port, ipv6);
    close_ports(fds);
    port = ports(fds, 1);
    test_client_info_sent_before_server_info(fds[0], port);
    close_ports(fds);
    port = ports(fds, 1);
    test_frames_before_upgrade(fds[0], port, ipv6);
    close_ports(fds);
    port = ports(fds, 1);
    test_large_send_refused_by_tls(fds[0], port, ipv6);
    close_ports(fds);
    for (enum packet_action action = CLOSE; action <= RESTART; action++) {
        port = ports(fds, 1);
        test_close_in_callback(fds[0], port, ipv6, action);
        close_ports(fds);
    }
    if (UTS_HAS_DEBUG) {
        port = ports(fds, 1);
        test_probe_finishes_after_flush(fds[0], port);
        close_ports(fds);
    }
    if (!ipv6)
        return 77;
    return 0;
}

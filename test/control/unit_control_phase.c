/* Every legal step of the control connection's phase, each driven at least once through the
 * client's entry points against an in-process server: the /key fetch and the Noise upgrade over
 * plain TCP and over TLS, the next address, the TLS fallback after the port-80 upgrade fails,
 * backoff and its end, a restart from each phase and shutdown. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include "control_fixture.h"
#include "proto/tls.h"
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* A control server on 127.0.0.1 that keeps its newest connection, over TLS when tls is set. It
 * answers the /key fetch when answer_key is set and reads everything else without a reply. */
static struct {
    struct loop_fd listener, peer;
    SSL_CTX *tls;
    SSL *ssl;
    int answer_key, answered;
    unsigned accepted;
    char request[2048];
    size_t got;
    uint16_t port;
} server = {.peer = {.fd = -1}};

static void drop_peer(void)
{
    if (server.peer.fd < 0)
        return;
    loop_del(&server.peer);
    close(server.peer.fd);
    server.peer.fd = -1;
    SSL_free(server.ssl);
    server.ssl = NULL;
}
/* Bytes from the peer: the count read, 0 at its end, or -1 when nothing is ready yet. */
static ssize_t peer_read(char *p, size_t n)
{
    if (!server.ssl) {
        ssize_t r = recv(server.peer.fd, p, n, 0);
        if (r < 0)
            return errno == EAGAIN || errno == EINTR ? -1 : 0;
        return r;
    }
    int r = SSL_read(server.ssl, p, (int)n);
    if (r > 0)
        return r;
    return SSL_get_error(server.ssl, r) == SSL_ERROR_WANT_READ ? -1 : 0;
}
static void send_key(void)
{
    static const char body[] =
        "{\"publicKey\":\"mkey:0101010101010101010101010101010101010101010101010101010101010101\"}";
    char reply[160];
    size_t len = fmt(reply, sizeof reply, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n%s",
                     (unsigned)(sizeof body - 1), body);
    if (server.ssl)
        CHECK(SSL_write(server.ssl, reply, (int)len) == (int)len);
    else
        CHECK(send(server.peer.fd, reply, len, 0) == (ssize_t)len);
}
static void on_peer(struct loop_fd *f, uint32_t events)
{
    (void)f;
    (void)events;
    ssize_t n = -1;
    while (server.got < sizeof server.request - 1 &&
           (n = peer_read(server.request + server.got, sizeof server.request - 1 - server.got)) > 0)
        server.got += (size_t)n;
    if (!n) {
        drop_peer();
        return;
    }
    server.request[server.got] = 0;
    if (server.answer_key && !server.answered && !strncmp(server.request, "GET /key", 8) &&
        strstr(server.request, "\r\n\r\n")) {
        server.answered = 1;
        send_key();
    }
}
static void on_accept(struct loop_fd *f, uint32_t events)
{
    (void)events;
    int fd = accept4(f->fd, NULL, NULL, SOCK_NONBLOCK);
    if (fd < 0)
        return;
    /* No Nagle, as Go's servers: OpenSSL writes each TLS 1.3 ticket on its own, and Nagle
     * would hold the second and the /key reply for a delayed ACK the virtual clock outruns. */
    int one = 1;
    CHECK(!setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
    drop_peer();
    server.peer = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = on_peer};
    server.got = 0;
    server.answered = 0;
    server.accepted++;
    if (server.tls) {
        server.ssl = SSL_new(server.tls);
        CHECK(server.ssl && SSL_set_fd(server.ssl, fd));
        SSL_set_accept_state(server.ssl);
    }
    CHECK(!loop_add(&server.peer));
}
static void listen_once(void)
{
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, "127.0.0.1"));
    server.listener = (struct loop_fd){
        .fd = listener_open(&addr, SOCK_NONBLOCK), .events = EPOLLIN, .cb = on_accept};
    server.port = addr.port;
    CHECK(!loop_add(&server.listener));
}
/* A TLS server context with a fresh certificate for 127.0.0.1, which the client trusts through
 * SSL_CERT_FILE. */
static SSL_CTX *tls_server(void)
{
    static char roots[SCRATCH_PATH_MAX];
    close(scratch_file(roots, sizeof roots, "uts-control-roots"));
    SSL_CTX *ctx = tls_context_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    X509 *cert = X509_new();
    CHECK(ctx && key && cert);
    CHECK(X509_set_version(cert, 2) && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    CHECK(X509_set_pubkey(cert, key) && X509_gmtime_adj(X509_getm_notBefore(cert), -60) &&
          X509_gmtime_adj(X509_getm_notAfter(cert), 3600));
    X509_NAME *name = X509_get_subject_name(cert);
    CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"127.0.0.1",
                                     -1, -1, 0));
    CHECK(X509_set_issuer_name(cert, name));
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "IP:127.0.0.1");
    CHECK(san && X509_add_ext(cert, san, -1) && X509_sign(cert, key, EVP_sha256()));
    CHECK(SSL_CTX_use_certificate(ctx, cert) && SSL_CTX_use_PrivateKey(ctx, key));
    BIO *file = BIO_new_file(roots, "w");
    CHECK(file && PEM_write_bio_X509(file, cert));
    BIO_free(file);
    X509_EXTENSION_free(san);
    X509_free(cert);
    EVP_PKEY_free(key);
    CHECK(!setenv("SSL_CERT_FILE", roots, 1));
    return ctx;
}

static enum control_phase awaited;
static unsigned awaited_accepts;
static int reached(void)
{
    return control_phase_current() == awaited && server.accepted >= awaited_accepts;
}
/* Run the loop until the phase is p, on a connection the server accepted as its n-th. */
static void drive_to(enum control_phase p, unsigned n)
{
    awaited = p;
    awaited_accepts = n;
    loop_drive_until(reached, 60000);
}
static int reached_without_backoff(void)
{
    CHECK(control_phase_current() != CONTROL_PHASE_BACKOFF);
    return reached();
}
/* As drive_to, failing if the connection backs off on the way. */
static void drive_without_backoff_to(enum control_phase p, unsigned n)
{
    awaited = p;
    awaited_accepts = n;
    loop_drive_until(reached_without_backoff, 60000);
}
/* A new client on url, in IDLE (from OFF), whose first login dial is the caller's to take. */
static void start(const char *url)
{
    control_shutdown();
    CHECK(control_phase_current() == CONTROL_PHASE_OFF);
    server.accepted = 0;
    control_test_start(
        url, "{}",
        &(const struct control_cb){.status = control_test_status, .login_keys = control_test_keys});
    CHECK(control_phase_current() == CONTROL_PHASE_IDLE);
}
/* Log in and dial at once: IDLE -> RESOLVING, and on to CONNECTING when the name resolves at
 * once. */
static void login(void)
{
    control_login(0, NULL);
    control_unschedule();
    control_work(NULL);
}
/* Pause, which restarts: whatever phase the connection is in closes to IDLE. */
static void restart_paused(void)
{
    control_set_paused(1);
    control_unschedule();
    control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_IDLE);
}

/* Plain TCP: the first of two addresses refuses (CONNECTING -> CONNECTING), the /key fetch
 * (CONNECTING -> KEY -> KEY_DONE), its close and the upgrade's dial (KEY_DONE -> IDLE ->
 * CONNECTING -> UPGRADE), then a restart from UPGRADE. */
static void plain_upgrade(void)
{
    char hosts[SCRATCH_PATH_MAX], url[64];
    int fd = scratch_file(hosts, sizeof hosts, "uts-control-hosts");
    static const char entries[] = "127.0.0.2 control.test\n127.0.0.1 control.test\n";
    CHECK(!write_all(fd, entries, sizeof entries - 1));
    close(fd);
    resolve_set_paths(NULL, hosts);
    fmt(url, sizeof url, "http://control.test:%u", (unsigned)server.port);
    server.tls = NULL;
    server.answer_key = 1;
    start(url);
    uint64_t started = loop_now();
    login();
    CHECK(control_phase_current() == CONTROL_PHASE_CONNECTING &&
          control_test_watchdog() == started + 2000); /* the first of two addresses */
    drive_to(CONTROL_PHASE_UPGRADE, 2);
    CHECK(!strncmp(server.request, "POST /ts2021 ", 13));
    restart_paused();
    CHECK(!unlink(hosts));
    resolve_set_paths(NULL, NULL);
}
/* A name the hosts file lacks waits for DNS (IDLE -> RESOLVING), and a restart closes it. */
static void resolving_restart(void)
{
    char empty[SCRATCH_PATH_MAX];
    close(scratch_file(empty, sizeof empty, "uts-control-hosts"));
    resolve_set_paths(empty, empty);
    start("http://control.test");
    login();
    CHECK(control_phase_current() == CONTROL_PHASE_RESOLVING);
    restart_paused();
    CHECK(!unlink(empty));
    resolve_set_paths(NULL, NULL);
}
/* The server never answers the /key fetch, and a restart closes it (KEY -> IDLE). */
static void key_restart(void)
{
    char url[64];
    fmt(url, sizeof url, "http://127.0.0.1:%u", (unsigned)server.port);
    server.tls = NULL;
    server.answer_key = 0;
    start(url);
    login();
    drive_to(CONTROL_PHASE_KEY, 1);
    restart_paused();
}
/* A plain server never answers the ClientHello of an https URL, and a restart closes it
 * (CONNECTING -> TLS_HANDSHAKE -> IDLE). */
static void handshake_restart(void)
{
    char url[64];
    fmt(url, sizeof url, "https://127.0.0.1:%u", (unsigned)server.port);
    server.tls = NULL;
    server.answer_key = 0;
    start(url);
    login();
    drive_to(CONTROL_PHASE_TLS_HANDSHAKE, 1);
    restart_paused();
}
/* The only address refuses: back off (CONNECTING -> IDLE -> BACKOFF), redial when the wait
 * ends (BACKOFF -> IDLE -> RESOLVING -> CONNECTING), and shut down while backing off (BACKOFF ->
 * IDLE -> OFF). A failure while idle backs off too (IDLE -> IDLE -> BACKOFF). */
static void refused_backoff(void)
{
    char url[64];
    fmt(url, sizeof url, "http://127.0.0.2:%u", (unsigned)server.port);
    start(url);
    login();
    CHECK(control_phase_current() == CONTROL_PHASE_CONNECTING);
    drive_to(CONTROL_PHASE_BACKOFF, 0);
    control_unschedule();
    control_work(NULL); /* as the work timer does when the wait ends */
    CHECK(control_phase_current() == CONTROL_PHASE_CONNECTING);
    drive_to(CONTROL_PHASE_BACKOFF, 0);
    control_shutdown();
    CHECK(control_phase_current() == CONTROL_PHASE_OFF);

    static char authkey[CONTROL_AUTHKEY_MAX + 1];
    memset(authkey, 'k', sizeof authkey - 1);
    start(url);
    control_login(0, authkey); /* too long: a failure with no connection */
    control_unschedule();
    control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF);
}
/* TLS: the /key fetch over TLS (CONNECTING -> TLS_HANDSHAKE -> KEY -> KEY_DONE), the upgrade's
 * plain dial to port 80, which nothing here answers, and its fallback at once, with no backoff
 * (CONNECTING -> IDLE -> CONNECTING), to TLS (TLS_HANDSHAKE -> UPGRADE); then the session, a failure in it (SESSION ->
 * IDLE -> BACKOFF) and the redial over TLS at once, as a Noise dial was recent. */
static void tls_fallback(SSL_CTX *ctx)
{
    char url[64];
    fmt(url, sizeof url, "https://127.0.0.1:%u", (unsigned)server.port);
    server.tls = ctx;
    server.answer_key = 1;
    start(url);
    login();
    drive_without_backoff_to(CONTROL_PHASE_UPGRADE, 2);
    CHECK(server.ssl && !strncmp(server.request, "POST /ts2021 ", 13));
    control_test_session(control_test_discard);
    CHECK(control_phase_current() == CONTROL_PHASE_SESSION);
    control_problem("control transport closed");
    drive_to(CONTROL_PHASE_BACKOFF, 2);
    drive_to(CONTROL_PHASE_UPGRADE, 3);
    CHECK(server.ssl && !strncmp(server.request, "POST /ts2021 ", 13));
    control_shutdown();
}

int main(void)
{
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR); /* the server writes to clients that left */
    CHECK(!loop_init());
    CHECK(control_phase_current() == CONTROL_PHASE_OFF);
    listen_once();
    SSL_CTX *ctx = tls_server();
    plain_upgrade();
    resolving_restart();
    key_restart();
    handshake_restart();
    refused_backoff();
    tls_fallback(ctx);
    control_shutdown();
    drop_peer();
    SSL_CTX_free(ctx);
    return 0;
}

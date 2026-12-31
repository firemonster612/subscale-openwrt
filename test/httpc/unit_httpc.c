/* httpc against an in-process server on loopback: the request bytes, a body larger than one
 * write, the response's status, headers and body, and each way an exchange fails. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "httpc/httpc.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct httpc client;
static uint8_t tls_buffer[TLS_BUFFER_SIZE], tx_buffer[HTTPC_TX_SIZE];
static unsigned done_status, done_calls;
static const char *done_error;
static char retry_after[16], body[64];
static size_t body_len;

static int header(void *ctx, const char *name, const char *value)
{
    (void)ctx;
    if (!strcmp(name, "retry-after"))
        strcpy(retry_after, value);
    return 0;
}
static int data(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > sizeof body - body_len)
        return -1;
    memcpy(body + body_len, p, n);
    body_len += n;
    return 0;
}
static void done(void *ctx, unsigned status, const char *error)
{
    (void)ctx;
    done_status = status;
    done_error = error;
    done_calls++;
}
/* A loopback server for one exchange; *port gets its port. */
static int server_open(uint16_t *port)
{
    struct netaddr at = listener_loopback(AF_INET);
    int fd = listener_open(&at, 0);
    *port = at.port;
    return fd;
}
/* Starts an exchange with the server on port; total_ms and handshake_ms bound it. */
static void start(const char *method, uint16_t port, const uint8_t *payload, size_t n,
                  const struct httpc_timeouts *timeouts, uint8_t https)
{
    static const struct http1_header extra[] = {{"User-Agent", "unit"}};
    const struct httpc_request r = {
        .head = {method, "/upload", "127.0.0.1:1", extra, 1, (int64_t)n},
        .body = payload,
        .host = "127.0.0.1",
        .port = port,
        .https = https,
        .timeouts = *timeouts};
    const struct httpc_handler h = {header, data, done, NULL};
    done_calls = done_status = 0;
    done_error = NULL;
    body_len = 0;
    *retry_after = 0;
    CHECK(!httpc_start(&client, &r, &h, tls_buffer, tx_buffer, sizeof tx_buffer));
}
static void wait_done(void)
{
    for (unsigned i = 0; i < 2000 && !done_calls; i++)
        loop_drive(1);
    CHECK(done_calls == 1);
}
/* Reads the request head and n body bytes from the server side. */
static void expect_request(int fd, const char *head, const uint8_t *payload, size_t n)
{
    static char got[8192];
    size_t want = strlen(head) + n;
    CHECK(want <= sizeof got && loop_drive_recv(fd, got, want) == want);
    CHECK(!memcmp(got, head, strlen(head)) && (!n || !memcmp(got + strlen(head), payload, n)));
}
static void exchange(void)
{
    static uint8_t payload[5000];
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)(i * 7);
    uint16_t port;
    int server = server_open(&port);
    const struct httpc_timeouts none = {0};
    start("POST", port, payload, sizeof payload, &none, 0);
    int fd = accept(server, NULL, NULL);
    CHECK(fd >= 0);
    expect_request(fd,
                   "POST /upload HTTP/1.1\r\nHost: 127.0.0.1:1\r\nUser-Agent: unit\r\n"
                   "Content-Length: 5000\r\n\r\n",
                   payload, sizeof payload);
    static const char reply[] = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\n"
                                "Content-Length: 5\r\n\r\nslow!";
    CHECK(send(fd, reply, sizeof reply - 1, 0) == sizeof reply - 1);
    wait_done();
    CHECK(done_status == 429 && !done_error && !strcmp(retry_after, "7") && body_len == 5 &&
          !memcmp(body, "slow!", 5));
    close(fd);

    /* A close-delimited body ends at EOF; a short one fails. */
    static const char *const replies[] = {"HTTP/1.1 200 OK\r\n\r\nall of it",
                                          "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"};
    for (unsigned i = 0; i < 2; i++) {
        start("GET", port, NULL, 0, &none, 0);
        fd = accept(server, NULL, NULL);
        expect_request(fd,
                       "GET /upload HTTP/1.1\r\nHost: 127.0.0.1:1\r\nUser-Agent: unit\r\n"
                       "Content-Length: 0\r\n\r\n",
                       NULL, 0);
        CHECK(send(fd, replies[i], strlen(replies[i]), 0) == (ssize_t)strlen(replies[i]));
        close(fd);
        wait_done();
        if (!i)
            CHECK(done_status == 200 && body_len == 9 && !memcmp(body, "all of it", 9));
        else
            CHECK(!done_status && !strcmp(done_error, "unexpected EOF"));
    }

    /* A HEAD response has no body despite its Content-Length. */
    start("HEAD", port, NULL, 0, &none, 0);
    fd = accept(server, NULL, NULL);
    static const char head_reply[] = "HTTP/1.1 103 Early Hints\r\nRetry-After: 99\r\n\r\n"
                                     "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n";
    CHECK(loop_drive_recv(fd, body, 1) == 1);
    CHECK(send(fd, head_reply, sizeof head_reply - 1, 0) == sizeof head_reply - 1);
    wait_done();
    CHECK(done_status == 204 && !body_len && !*retry_after);
    close(fd);

    /* Silence: the exchange's deadline, then the TLS handshake's. */
    const struct httpc_timeouts total = {.total_ms = 30}, handshake = {.handshake_ms = 30};
    start("GET", port, NULL, 0, &total, 0);
    fd = accept(server, NULL, NULL);
    wait_done();
    CHECK(!done_status && !strcmp(done_error, "context deadline exceeded"));
    close(fd);
    start("GET", port, NULL, 0, &handshake, 1);
    fd = accept(server, NULL, NULL);
    wait_done();
    CHECK(!done_status && !strcmp(done_error, "TLS handshake timeout"));
    close(fd);

    /* Cancel: done never runs, and the client takes the next exchange. */
    start("GET", port, NULL, 0, &none, 0);
    const struct httpc_request busy = {
        .head = {.method = "GET", .target = "/", .host = "h"}, .host = "h", .port = 1};
    const struct httpc_handler h = {NULL, NULL, done, NULL};
    CHECK(httpc_start(&client, &busy, &h, tls_buffer, tx_buffer, sizeof tx_buffer) == -1);
    httpc_cancel(&client);
    fd = accept(server, NULL, NULL);
    close(fd);
    loop_drive(20);
    CHECK(!done_calls);
    close(server);

    /* Nobody listening. */
    start("GET", port, NULL, 0, &none, 0);
    wait_done();
    CHECK(!done_status && !strcmp(done_error, "connection refused"));
}
static SSL_CTX *tls_server(const char *roots)
{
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
    return ctx;
}

static void read_tls_request(SSL *peer)
{
    char request[256];
    for (unsigned i = 0; i < 2000; i++) {
        int n = SSL_read(peer, request, sizeof request);
        if (n > 0)
            return;
        CHECK(SSL_get_error(peer, n) == SSL_ERROR_WANT_READ);
        loop_drive(1);
    }
    CHECK(!"HTTPS request did not arrive");
}

static void close_tls_response(SSL_CTX *ctx, int fd, size_t tail)
{
    SSL *peer = SSL_new(ctx);
    CHECK(peer && !fcntl(fd, F_SETFL, O_NONBLOCK) && SSL_set_fd(peer, fd));
    SSL_set_accept_state(peer);
    read_tls_request(peer);
    static const char reply[] = "HTTP/1.1 200 OK\r\n\r\nbody";
    CHECK(SSL_write(peer, reply, sizeof reply - 1) == sizeof reply - 1);
    if (tail) {
        BIO *wire = BIO_new(BIO_s_mem());
        CHECK(wire);
        SSL_set0_wbio(peer, wire);
        CHECK(SSL_write(peer, "more", 4) == 4);
        char *record;
        CHECK(BIO_get_mem_data(wire, &record) > (long)tail);
        CHECK(send(fd, record, tail, 0) == (ssize_t)tail);
    }
    SSL_free(peer);
    close(fd);
}

static void https_eof(void)
{
    char dir[256], roots[256];
    scratch_unused_file(dir, roots, sizeof roots, "httpc-roots");
    SSL_CTX *ctx = tls_server(roots);
    CHECK(!setenv("SSL_CERT_FILE", roots, 1));
    uint16_t port;
    int server = server_open(&port);
    const struct httpc_timeouts timeouts = {.total_ms = 5000};
    /* At a record boundary, in the next record's header, and in its payload. */
    const size_t tails[] = {0, 1, 6};
    for (size_t i = 0; i < sizeof tails / sizeof tails[0]; i++) {
        start("GET", port, NULL, 0, &timeouts, 1);
        int fd = accept(server, NULL, NULL);
        CHECK(fd >= 0);
        close_tls_response(ctx, fd, tails[i]);
        wait_done();
        CHECK(body_len == 4 && !memcmp(body, "body", 4));
        if (tails[i])
            CHECK(!done_status && done_error && !strcmp(done_error, "unexpected EOF"));
        else
            CHECK(done_status == 200 && !done_error);
    }
    close(server);
    SSL_CTX_free(ctx);
    CHECK(!unsetenv("SSL_CERT_FILE"));
    scratch_remove(dir);
}
int main(void)
{
    CHECK(!loop_init() && !resolve_init(NULL, NULL));
    exchange();
    https_eof();
    return 0;
}

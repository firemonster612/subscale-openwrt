#define _POSIX_C_SOURCE 200809L
/* Real TCP transport for the sans-IO TLS client, with deterministic echo checks. */
#include "../support/memory.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/log.h"
#include "base/loop.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include "proto/tls.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static struct tls_conn conn;
static uint8_t buffer[TLS_BUFFER_SIZE], payload[16384];
static int fd;
static size_t received;
static int transport(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}
static int data(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    for (size_t i = 0; i < n; i++)
        if (p[i] != (uint8_t)((received + i) * 17 + 3))
            return -1;
    received += n;
    return 0;
}
static int receive(void)
{
    uint8_t in[4096];
    ssize_t n;
    do
        n = read(fd, in, sizeof in);
    while (n < 0 && errno == EINTR);
    if (n <= 0)
        return -1;
    /* Every framing field is split, including handshake and encrypted records. */
    for (ssize_t i = 0; i < n; i++)
        if (tls_feed(&conn, in + i, 1)) {
            log_printf("TLS error=%d state=%d\n", conn.error, conn.state);
            return -1;
        }
    return 0;
}
static void metrics(void)
{
    log_printf("tlscheck sizeof_conn=%u buffer=%u\n", (unsigned)sizeof conn,
               (unsigned)sizeof buffer);
    (void)test_memory_report();
}
static void doh_reply(void *ctx, const uint8_t *reply, size_t len)
{
    int *status = ctx;
    if (!len)
        *status = 5;
    else if (len == 12 && reply[0] == 0x12 && reply[1] == 0x34 && reply[2] == 0x81)
        *status = 0;
    loop_stop();
}
static int doh_check(const char *port, const char *roots, const char *host)
{
    static const uint8_t wire[12] = {0x12, 0x34, 1};
    uint8_t arena[256], answer[DNS_FWD_PACKET];
    struct dns_config config;
    char url[96];
    int status = 6;
    if (setenv("SSL_CERT_FILE", roots, 1) || loop_init() ||
        fmt(url, sizeof url, "https://%s:%s/dns-query", host, port) >= sizeof url ||
        dns_config_init(&config, arena, sizeof arena) || dns_config_set_resolver(&config, url))
        return 2;
    const struct dns_doh_request request = {
        .query = wire, .len = sizeof wire, .answer = answer, .done = doh_reply, .ctx = &status};
    if (dns_doh_start(&config, dns_at(&config, config.defaults), &request) || loop_run())
        status = 3;
    dns_doh_close_all();
    return status;
}
int main(int argc, char **argv)
{
    if (argc < 4)
        return 2;
    signal(SIGPIPE, SIG_IGN);
    alarm(20);
    if (argc > 4 && !strncmp(argv[4], "doh-", 4))
        return doh_check(argv[1], argv[2], argv[3]);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[1]))};
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr))
        return 3;
    static const uint8_t alpn[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    struct tls_options options = {
        .server_name = argv[3],
        .alpn = alpn,
        .alpn_len = sizeof alpn,
        .verify = {.roots = *argv[2] ? argv[2] : NULL, .now = 1800000000}};
    if (argc > 4 && (!strcmp(argv[4], "expired") || !strcmp(argv[4], "pin-expired")))
        options.verify.now = 2200000000;
    if (argc > 4 && !strcmp(argv[4], "insecure"))
        options.verify.mode = X509_INSECURE;
    /* front-insecure: derpconn_tls_options verifies a differing CertName despite insecure. */
    if (argc > 4 &&
        (!strcmp(argv[4], "front") || !strcmp(argv[4], "certname") ||
         !strcmp(argv[4], "front-insecure")))
        options.verify.hostname = "localhost";
    /* pin-insecure: a pin cannot be combined with insecure, so it is the pin alone. */
    if (argc > 4 && !strncmp(argv[4], "pin", 3)) {
        static uint8_t digest[32];
        if (argc != 6 || hex_decode(digest, argv[5], 64))
            return 2;
        options.verify.mode = X509_VERIFY_PIN;
        options.verify.cert_sha256 = digest;
    }
    const struct tls_callbacks callbacks = {transport, data};
    if (tls_init(&conn, &options, &callbacks, NULL, buffer, sizeof buffer))
        return 4;
    while (!tls_ready(&conn))
        if (receive())
            return 5;
    if (conn.alpn_len != 8 || memcmp(conn.alpn, "http/1.1", 8))
        return 6;
    static const size_t lengths[] = {1, 16384, 100 * 1024};
    size_t sent = 0;
    for (size_t j = 0; j < sizeof lengths / sizeof lengths[0]; j++) {
        size_t left = lengths[j];
        while (left) {
            size_t n = left < sizeof payload ? left : sizeof payload;
            for (size_t i = 0; i < n; i++)
                payload[i] = (uint8_t)((sent + i) * 17 + 3);
            if (tls_write(&conn, payload, n))
                return 7;
            sent += n;
            left -= n;
            while (received < sent)
                if (receive())
                    return 8;
        }
    }
    while (!tls_closed(&conn))
        if (receive())
            return 9;
    if (tls_close(&conn))
        return 10;
    close(fd);
    metrics();
    tls_destroy(&conn);
    return received == sent ? 0 : 11;
}

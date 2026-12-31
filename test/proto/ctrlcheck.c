/* Blocking socket adapter exercising the production sans-IO control modules. */
#define _POSIX_C_SOURCE 200809L
#include "../support/memory.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/random.h"
#include "proto/ctrlconn.h"
#include "proto/json.h"
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static struct ctrlconn conn;
static struct ctrlconn_key key;
static uint8_t scratch[TS2021_MAX_MESSAGE], message[TS2021_MAX_PLAINTEXT + 1];
struct received {
    uint8_t bytes[TS2021_MAX_PLAINTEXT + 1];
    size_t n;
};
static int socket_write(void *ctx, const uint8_t *p, size_t n)
{
    int fd = *(int *)ctx;
    while (n) {
        ssize_t sent = write(fd, p, n);
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent <= 0)
            return -1;
        p += sent;
        n -= (size_t)sent;
    }
    return 0;
}
static int receive(void *ctx, const uint8_t *p, size_t n)
{
    struct received *r = ctx;
    if (n > sizeof r->bytes - r->n)
        return -1;
    memcpy(r->bytes + r->n, p, n);
    r->n += n;
    return 0;
}
static int key_body(void *ctx, const uint8_t *p, size_t n)
{
    return ctrlconn_key_feed(ctx, p, n) < 0 ? -1 : 0;
}
static int dial(unsigned port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct timeval timeout = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr)) {
        close(fd);
        return -1;
    }
    return fd;
}
static int pump(int fd, struct received *r, size_t want)
{
    uint8_t buf[137];
    while (!conn.transport.ready || r->n < want) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            perror("read control");
            return -1;
        }
        if (ctrlconn_feed(&conn, buf, (size_t)n, receive, r)) {
            fd_printf(2, "control feed failed, ready=%u bytes=", conn.transport.ready);
            for (ssize_t i = 0; i < n; i++)
                fd_printf(2, "%02x", buf[i]);
            fputc('\n', stderr);
            return -1;
        }
    }
    return r->n == want ? 0 : -1;
}
static int run(unsigned port, const struct machine_private *machine, uint16_t capver)
{
    char host[32];
    fmt(host, sizeof host, "127.0.0.1:%u", port);
    int fd = dial(port);
    if (fd < 0) {
        perror("connect key");
        return -1;
    }
    ctrlconn_key_init(&key);
    struct http1 http;
    http1_init(&http, 0, key_body, &key);
    if (ctrlconn_key_request(host, capver, socket_write, &fd)) {
        close(fd);
        return -1;
    }
    int ret = HTTP1_MORE;
    while (ret == HTTP1_MORE) {
        uint8_t buf[137];
        size_t used;
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            perror("read key");
            close(fd);
            return -1;
        }
        ret = http1_feed(&http, buf, (size_t)n, &used);
        if (used != (size_t)n)
            ret = HTTP1_ERROR;
    }
    close(fd);
    if (ret != HTTP1_DONE || http.status != 200 || ctrlconn_key_feed(&key, 0, 0) != JSON_DONE) {
        fd_printf(2, "key response failed: HTTP %u, parser %d\n", http.status, ret);
        return -1;
    }
    fd = dial(port);
    if (fd < 0)
        return -1;
    struct machine_private ephemeral;
    random_bytes(ephemeral.b, sizeof ephemeral.b);
    const struct ctrlconn_keys keys = {
        .machine = machine, .ephemeral = &ephemeral, .server = &key.key};
    ret = ctrlconn_start(&conn, host, &keys, capver, socket_write, &fd);
    crypto_wipe(&ephemeral, sizeof ephemeral);
    if (ret)
        goto out;
    struct received got = {0};
    static const uint8_t early[] = {255, 255, 255, 'T', 'S', 0, 0, 0, 2, '{', '}'};
    if (pump(fd, &got, sizeof early) || memcmp(got.bytes, early, sizeof early)) {
        ret = -1;
        goto out;
    }
    const size_t sizes[] = {0, 1, 1000, TS2021_MAX_PLAINTEXT, TS2021_MAX_PLAINTEXT + 1};
    for (unsigned c = 0; c < sizeof sizes / sizeof sizes[0]; c++) {
        size_t n = sizes[c];
        got.n = 0;
        for (size_t i = 0; i < n; i++)
            message[i] = (uint8_t)(i * 31 + n);
        if (ts2021_write(&conn.transport, message, n, scratch, socket_write, &fd) ||
            pump(fd, &got, n) || memcmp(got.bytes, message, n)) {
            fd_printf(2, "echo mismatch for %zu bytes\n", n);
            ret = -1;
            goto out;
        }
    }
out:
    ts2021_close(&conn.transport);
    close(fd);
    return ret;
}
int main(int argc, char **argv)
{
    /* port, the machine key's hex, and the server's tailcfg.CurrentCapabilityVersion. */
    if (argc != 4 || strlen(argv[2]) != 64)
        return 2;
    char *end;
    unsigned long port = strtoul(argv[1], &end, 10);
    if (*end || !port || port > 65535)
        return 2;
    unsigned long capver = strtoul(argv[3], &end, 10);
    if (*end || !capver || capver > 65535)
        return 2;
    struct machine_private machine;
    if (hex_decode(machine.b, argv[2], 64))
        return 2;
    signal(SIGPIPE, SIG_IGN);
    int ret = run((unsigned)port, &machine, (uint16_t)capver);
    crypto_wipe(&machine, sizeof machine);
    if (ret)
        return 1;
    fd_printf(1, "C control pass, state=%zu, rx=%d, tx scratch=%zu\n", sizeof conn,
              TS2021_MAX_MESSAGE, sizeof scratch);
    (void)test_memory_report();
    return 0;
}

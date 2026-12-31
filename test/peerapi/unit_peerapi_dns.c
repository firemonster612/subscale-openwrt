/* Full TCP DNS answers must survive PeerAPI binary and JSON HTTP replies. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/send_fault.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/parse.h"
#include "conn/conn.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "peerapi/peerapi.h"
#include "proto/json_write.h"
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

enum {
    TXT_COUNT = 24,
    TXT_BYTES = 255
};
static struct loop_fd upstream, server, client;
static uint8_t answer[8192], query[1024], reply[16384];
static size_t query_used, answer_len, sent, received;
static void serve(struct loop_fd *fd, uint32_t events)
{
    if (events & EPOLLIN) {
        ssize_t n = recv(fd->fd, query + query_used, sizeof query - query_used, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return;
        CHECK(n > 0);
        query_used += (size_t)n;
        if (query_used < 2 || query_used < (size_t)be16(query) + 2)
            return;
        memcpy(answer, query, query_used);
        answer[4] = 0x81;
        answer[5] = 0x80;
        put_be16(answer + 8, 1);
        answer_len = query_used;
        memcpy(answer + answer_len, "\xc0\x0c\0\x10\0\1\0\0\0\x3c\x18\0", 12);
        answer_len += 12;
        for (unsigned i = 0; i < TXT_COUNT; i++) {
            answer[answer_len++] = TXT_BYTES;
            memset(answer + answer_len, 'x', TXT_BYTES);
            answer_len += TXT_BYTES;
        }
        put_be16(answer, (uint16_t)(answer_len - 2));
        CHECK(!loop_mod(fd, EPOLLOUT));
    }
    if (events & EPOLLOUT) {
        ssize_t n = send(fd->fd, answer + sent, answer_len - sent, MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return;
        CHECK(n > 0);
        sent += (size_t)n;
        if (sent == answer_len) {
            loop_del(fd);
            close(fd->fd);
        }
    }
}
static void accept_query(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    server = (struct loop_fd){.fd = accept4(fd->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC),
                              .events = EPOLLIN,
                              .cb = serve};
    CHECK(server.fd >= 0 && !loop_add(&server));
    query_used = sent = 0;
}
static void read_reply(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    CHECK(received < sizeof reply - 1);
    ssize_t n = recv(fd->fd, reply + received, sizeof reply - received - 1, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    CHECK(n >= 0);
    received += (size_t)n;
    reply[received] = 0;
    if (!n)
        loop_stop();
}
/* Send one request with replies fragmented; returns the 200 reply's body and length. */
static char *exchange(uint16_t port, const char *request, size_t n, size_t *len)
{
    client = (struct loop_fd){
        .fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), .events = EPOLLIN, .cb = read_reply};
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)};
    CHECK(client.fd >= 0 && !connect(client.fd, (struct sockaddr *)&addr, sizeof addr));
    CHECK(send(client.fd, request, n, MSG_NOSIGNAL) == (ssize_t)n);
    send_fault_fragment = 257;
    received = 0;
    CHECK(!loop_add(&client));
    loop_drive_run(3000);
    send_fault_fragment = 0;
    loop_del(&client);
    close(client.fd);
    CHECK(!memcmp(reply, "HTTP/1.1 200 ", 13));
    char *body = strstr((char *)reply, "\r\n\r\n");
    CHECK(body);
    body += 4;
    *len = received - (size_t)(body - (char *)reply);
    return body;
}
static size_t post(char *request, size_t cap, const uint8_t *q, size_t len)
{
    size_t n =
        fmt(request, cap,
            "POST /dns-query HTTP/1.1\r\nHost: peer\r\nContent-Type: application/dns-message\r\n"
            "Content-Length: %zu\r\n\r\n",
            len);
    memcpy(request + n, q, len);
    return n + len;
}
static void ask(uint16_t port, int pretty)
{
    char request[512];
    size_t n, len;
    if (pretty)
        n = fmt(request, sizeof request,
                "GET /dns-query?q=large.test&t=txt HTTP/1.1\r\nHost: peer\r\n\r\n");
    else {
        uint8_t q[512];
        n = post(request, sizeof request, q, dnsmsg_query(q, 0x1234, "large.test", 16));
    }
    char *body = exchange(port, request, n, &len);
    if (!pretty) {
        CHECK(len == answer_len - 2 && be16((uint8_t *)body) == 0x1234);
        CHECK(!memcmp(body + 2, answer + 4, len - 2));
    } else {
        char expected[TXT_COUNT * (TXT_BYTES + 3) + 3];
        size_t off = 0;
        expected[off++] = '[';
        for (unsigned i = 0; i < TXT_COUNT; i++) {
            if (i)
                expected[off++] = ',';
            expected[off++] = '"';
            memset(expected + off, 'x', TXT_BYTES);
            off += TXT_BYTES;
            expected[off++] = '"';
        }
        expected[off++] = ']';
        expected[off++] = '\n';
        CHECK(len == off && !memcmp(body, expected, off));
    }
}
/* A name in ExitNodeFilteredSet: marshalResponse (net/dns/resolver/tsdns.go:1203-1208)
 * packs the query's own header with QR, AA and REFUSED, and RA when RD is set. The
 * expected flags are what the reference returned for each query's flags. */
static void refused(uint16_t port)
{
    static const uint16_t cases[][2] = {{0x0000, 0x8405}, {0x0100, 0x8585}, {0x0120, 0x85a5},
                                        {0x0010, 0x8415}, {0x0130, 0x85b5}, {0x1100, 0x9585},
                                        {0x2000, 0xa405}, {0x0200, 0x8605}, {0x0400, 0x8405},
                                        {0x0080, 0x8485}, {0x0040, 0x8405}, {0x7fff, 0xffb5}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t q[512];
        char request[512];
        size_t len = dnsmsg_query(q, 0x4321, "x.blocked.test", 1);
        put_be16(q + 2, cases[i][0]);
        char *body = exchange(port, request, post(request, sizeof request, q, len), &len);
        uint8_t *a = (uint8_t *)body;
        CHECK(len == 32 && be16(a) == 0x4321 && be16(a + 2) == cases[i][1]);
        CHECK(be16(a + 4) == 1 && !be16(a + 6) && !be16(a + 8) && !be16(a + 10));
        CHECK(!memcmp(a + 12, q + 12, len - 12));
    }
}
int main(void)
{
    CHECK(!loop_init());
    static const struct engine_cb cb;
    CHECK(!engine_init(NULL, 0, &cb));
    struct netaddr addr = listener_loopback(AF_INET);
    upstream = (struct loop_fd){.fd = listener_open(&addr, SOCK_NONBLOCK | SOCK_CLOEXEC),
                                .events = EPOLLIN,
                                .cb = accept_query};
    CHECK(!loop_add(&upstream));
    struct node_private priv = {{1}};
    uint8_t pub[32], arena[8192];
    char key[65], json[1024];
    crypto_x25519_base(pub, priv.b);
    hex_encode(key, pub, sizeof pub);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"nodekey:%s\","
                   "\"Addresses\":[\"127.0.0.1/32\"]},\"DNSConfig\":{\"Resolvers\":["
                   "{\"Addr\":\"127.0.0.1:%u\"}],\"ExitNodeFilteredSet\":[\".blocked.test\"]}}",
                   key, addr.port);
    struct netmap map;
    netmap_fixture(&map, arena, sizeof arena, json, n);
    struct ipn_prefs prefs = {.corp_dns = 1};
    engine_reconfig(&map, &priv, &prefs);
    conn_init("lo");
    CHECK(peerapi_reconfig(&map, &prefs));
    struct json_w w;
    json_w_init(&w, json, sizeof json - 1);
    json_obj(&w);
    peerapi_services(&w, NULL);
    json_obj_end(&w);
    json[w.len] = 0;
    char *value = strstr(json, "\"Port\":");
    uint64_t port;
    CHECK(value);
    value += 7;
    CHECK(!parse_u64(value, strspn(value, "0123456789"), 10, &port));
    ask((uint16_t)port, 0);
    ask((uint16_t)port, 1);
    refused((uint16_t)port);
    peerapi_reconfig(NULL, NULL);
    engine_close();
    loop_del(&upstream);
    close(upstream.fd);
    return 0;
}

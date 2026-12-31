/* PeerAPI must return the full TCP answer after a truncated UDP reply. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/port_pair.h"
#include "../support/scratch.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "dns/dns_debug.h"
#include "dns/dns_fwd.h"
#include "dns/dns_peer.h"
#include "proto/json_write.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

static const uint8_t wire[] = {0x12, 0x34, 1,   0,   0, 1,   0,   0,   0,   0, 0, 0,  5, 'l',
                               'a',  'r',  'g', 'e', 4, 't', 'e', 's', 't', 0, 0, 16, 0, 1};
static struct loop_fd udp, tcp, client;
static uint8_t answer[DNS_MAX_ANSWER + 2], request[sizeof wire + 2];
static size_t used, sent, answer_len;
static unsigned completions;
static void udp_reply(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    uint8_t p[sizeof wire];
    union sockaddr_inet src;
    socklen_t len = sizeof src;
    CHECK(recvfrom(fd->fd, p, sizeof p, 0, &src.sa, &len) == sizeof wire);
    p[2] = 0x83;
    p[3] = 0x80;
    CHECK(sendto(fd->fd, p, sizeof p, 0, &src.sa, len) == sizeof p);
}
static void tcp_reply(struct loop_fd *fd, uint32_t events)
{
    if (events & EPOLLIN) {
        ssize_t n = recv(fd->fd, request + used, sizeof request - used, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return;
        CHECK(n > 0);
        used += (size_t)n;
        if (used != sizeof request)
            return;
        put_be16(answer, (uint16_t)answer_len);
        memcpy(answer + 2, request + 2, sizeof wire);
        answer[4] = 0x81;
        answer[5] = 0x80;
        put_be16(answer + 8, 1);
        size_t off = sizeof request;
        memcpy(answer + off, "\xc0\x0c\0\x10\0\1\0\0\0\x3c", 10);
        off += 10;
        put_be16(answer + off, (uint16_t)(answer_len - sizeof wire - 12));
        off += 2;
        while (off < answer_len + 2) {
            size_t bytes = answer_len + 1 - off;
            if (bytes > 255)
                bytes = 255;
            answer[off++] = (uint8_t)bytes;
            memset(answer + off, 'x', bytes);
            off += bytes;
        }
        CHECK(!loop_mod(fd, EPOLLOUT));
    }
    if (events & EPOLLOUT) {
        ssize_t n = send(fd->fd, answer + sent, answer_len + 2 - sent, MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return;
        CHECK(n > 0);
        sent += (size_t)n;
        if (sent == answer_len + 2) {
            loop_del(fd);
            close(fd->fd);
        }
    }
}
static void accept_query(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    client = (struct loop_fd){.fd = accept4(fd->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC),
                              .events = EPOLLIN,
                              .cb = tcp_reply};
    CHECK(client.fd >= 0 && !loop_add(&client));
    used = sent = 0;
}
static void done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == answer_len && be16(p) == 0x1234 && !(p[2] & 2));
    CHECK(!memcmp(p + 2, answer + 4, n - 2));
    completions++;
    loop_stop();
}
static void stub_reply(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    uint8_t p[sizeof wire];
    union sockaddr_inet src;
    socklen_t len = sizeof src;
    CHECK(recvfrom(fd->fd, p, sizeof p, 0, &src.sa, &len) == sizeof wire);
    p[2] = 0x81;
    p[3] = 0x80;
    CHECK(sendto(fd->fd, p, sizeof p, 0, &src.sa, len) == sizeof p);
}

static void stub_done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == sizeof wire && be16(p) == 0x1234 && p[2] == 0x81 && p[3] == 0x80);
    completions++;
    loop_stop();
}

static void test_resolved_peer_query(void)
{
    write_file("/etc/resolv.conf",
               "# This is managed by systemd-resolved\nnameserver 127.0.0.53\n");
    char text[128];
    struct json_w json;
    json_w_init(&json, text, sizeof text);
    CHECK_STR(dns_debug_osconfig(&json), DNS_OSCONFIG_UNSUPPORTED);

    CHECK(!loop_init());
    struct netaddr addr = {.family = AF_INET, .port = 53, .ip = {127, 0, 0, 53}};
    struct loop_fd stub = {
        .fd = listener_bind(&addr, SOCK_DGRAM | SOCK_CLOEXEC), .events = EPOLLIN, .cb = stub_reply};
    CHECK(stub.fd >= 0 && !loop_add(&stub));
    uint8_t mem[256];
    struct dns_config c;
    CHECK(!dns_config_init(&c, mem, sizeof mem));
    c.accept_dns = DNS_ACCEPT_ON;
    CHECK(!dns_peer_start(&c, wire, sizeof wire, stub_done, NULL));
    loop_drive_run(1000);
    CHECK_INT(completions, 1);
    loop_close(&stub);
}

int main(void)
{
    if (UTS_HAS_RESOLVED)
        CHECK(scratch_chroot("dns-peer-resolved", test_resolved_peer_query));
    CHECK(!loop_init());
    struct sockaddr_in addr;
    udp = (struct loop_fd){.fd = -1, .events = EPOLLIN, .cb = udp_reply};
    tcp = (struct loop_fd){.fd = -1, .events = EPOLLIN, .cb = accept_query};
    port_pair(&udp.fd, &tcp.fd, &addr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(!listen(tcp.fd, 1));
    CHECK(!loop_add(&udp) && !loop_add(&tcp));
    uint8_t mem[1024];
    struct dns_config c;
    CHECK(!dns_config_init(&c, mem, sizeof mem));
    c.accept_dns = DNS_ACCEPT_ON;
    char resolver[64];
    fmt(resolver, sizeof resolver, "127.0.0.1:%u", ntohs(addr.sin_port));
    CHECK(!dns_config_set_resolver(&c, resolver));
    const size_t lengths[] = {1600, DNS_MAX_ANSWER, DNS_MAX_ANSWER};
    for (unsigned i = 0; i < 3; i++) {
        answer_len = lengths[i];
        if (i < 2)
            CHECK(!dns_peer_start(&c, wire, sizeof wire, done, NULL));
        else {
            struct dns_forward route = {.resolvers = c.defaults};
            CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_TCP,
                                 (struct dns_fwd_completion){.done = done, .ctx = NULL}));
        }
        loop_drive_run(3000);
        CHECK_INT(completions, i + 1);
    }
    dns_fwd_cancel_all();
    loop_del(&udp);
    loop_del(&tcp);
    close(udp.fd);
    close(tcp.fd);
    return 0;
}

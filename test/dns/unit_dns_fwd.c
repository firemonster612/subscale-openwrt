/* Exercise the upstream seam using real sockets and independent DNS wire bytes. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "../support/port_pair.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "dns/dns_fwd.h"
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static struct loop_fd authority, rogue, truncating;
static unsigned completions;
/* How the authority answers, and so the rcode the client gets back. */
static enum authority_reply {
    AUTHORITY_SPOOFED_FIRST, /* a rogue source and a wrong ID before its answer: success */
    AUTHORITY_REFUSES,       /* REFUSED from the only upstream: SERVFAIL */
    AUTHORITY_FAILS,         /* SERVFAIL */
    AUTHORITY_ALL_REFUSE     /* REFUSED from every upstream, over UDP and TCP: REFUSED */
} authority_reply;
static const uint8_t client_rcode[] = {
    [AUTHORITY_SPOOFED_FIRST] = DNSMSG_RCODE_SUCCESS,
    [AUTHORITY_REFUSES] = DNSMSG_RCODE_SERVER_FAILURE,
    [AUTHORITY_FAILS] = DNSMSG_RCODE_SERVER_FAILURE,
    [AUTHORITY_ALL_REFUSE] = DNSMSG_RCODE_REFUSED,
};
static size_t large_reply_len, client_limit;
static const uint8_t wire[] = {0x12, 0x34, 1,   0,   0,   1,   0, 0, 0, 0, 0,
                               0,    4,    't', 'e', 's', 't', 0, 0, 1, 0, 1};
static void txt_record(uint8_t *p, size_t len)
{
    put_be16(p, 0xc00c);
    put_be16(p + 2, 16);
    put_be16(p + 4, 1);
    put_be32(p + 6, 0);
    put_be16(p + 10, (uint16_t)(len - 12));
    memset(p + 12, 0, len - 12);
}
static void serve(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    uint8_t p[4200];
    union sockaddr_inet src;
    socklen_t slen = sizeof src;
    ssize_t n = recvfrom(fd->fd, p, sizeof p, 0, &src.sa, &slen);
    if (large_reply_len) {
        CHECK(n == (ssize_t)(sizeof wire + (client_limit == 512 ? 0 : 11)));
        p[2] |= 128;
        put_be16(p + 6, 2);
        put_be16(p + 10, 0);
        txt_record(p + sizeof wire, 1000 - sizeof wire);
        txt_record(p + 1000, large_reply_len - 1000);
        CHECK(sendto(fd->fd, p, large_reply_len, 0, &src.sa, slen) == (ssize_t)large_reply_len);
        return;
    }
    CHECK(n == sizeof wire);
    p[2] |= 128;
    if (authority_reply == AUTHORITY_SPOOFED_FIRST) {
        /* Matching ID from a wrong source, then a wrong ID from the right source. */
        p[3] = 3;
        CHECK(sendto(rogue.fd, p, n, 0, &src.sa, slen) == n);
        p[0] ^= 1;
        CHECK(sendto(fd->fd, p, n, 0, &src.sa, slen) == n);
        p[0] ^= 1;
        p[3] = 0x80;
    } else if (authority_reply == AUTHORITY_FAILS)
        p[3] = DNSMSG_RCODE_SERVER_FAILURE;
    else
        p[3] = DNSMSG_RCODE_REFUSED;
    CHECK(sendto(fd->fd, p, n, 0, &src.sa, slen) == n);
}
static void done(void *ctx, const uint8_t *p, size_t n)
{
    CHECK(ctx == &completions && n == sizeof wire && be16(p) == 0x1234);
    CHECK_INT(p[3] & DNSMSG_FLAG_RCODE, client_rcode[authority_reply]);
    completions++;
    loop_stop();
}
static void large_done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    size_t want = large_reply_len > 4095 ? 1000 : large_reply_len;
    CHECK(n == want && be16(p) == 0x1234);
    CHECK(!!(p[2] & 2) == (large_reply_len > client_limit));
    CHECK(be16(p + 6) == (want == 1000 ? 1 : 2));
    loop_stop();
}
static void large_answers(const struct dns_config *c, const struct dns_forward *route)
{
    const size_t lengths[] = {1500, 4000, 4200}, limits[] = {512, 1232, 4095};
    uint8_t query[sizeof wire + 11] = {0};
    memcpy(query, wire, sizeof wire);
    put_be16(query + sizeof wire + 1, 41);
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        large_reply_len = lengths[i];
        for (size_t j = 0; j < sizeof limits / sizeof limits[0]; j++) {
            client_limit = limits[j];
            query[11] = j != 0;
            put_be16(query + sizeof wire + 3, (uint16_t)client_limit);
            CHECK(!dns_fwd_start(c, route, query, j ? sizeof query : sizeof wire, DNS_FWD_UDP,
                                 (struct dns_fwd_completion){.done = large_done, .ctx = NULL}));
            loop_drive_run(3000);
        }
    }
    large_reply_len = 0;
}
static void refuse_tcp(int listener)
{
    alarm(10);
    for (unsigned i = 0; i < 3 * DNS_FWD_UPSTREAMS; i++) {
        int fd = accept(listener, NULL, NULL);
        uint8_t p[2 + sizeof wire];
        CHECK(fd >= 0 && recv(fd, p, sizeof p, MSG_WAITALL) == sizeof p);
        CHECK(be16(p) == sizeof wire);
        p[4] |= 128;
        p[5] = DNSMSG_RCODE_REFUSED;
        CHECK(!write_all(fd, p, sizeof p));
        close(fd);
    }
    _exit(0);
}
/* tcp is bound to the authority's port, addr. */
static void all_refused(int tcp, const struct sockaddr_in *addr)
{
    CHECK(!listen(tcp, 8));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid)
        refuse_tcp(tcp);
    close(tcp);
    authority_reply = AUTHORITY_ALL_REFUSE;
    const unsigned counts[] = {4, 5, 8};
    for (unsigned i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        char json[512] = "{\"Node\":{\"ID\":1},\"DNSConfig\":{\"Resolvers\":[";
        for (unsigned j = 0; j < counts[i]; j++) {
            size_t n = strlen(json);
            fmt(json + n, sizeof json - n, "%s{\"Addr\":\"127.0.0.1:%u\"}", j ? "," : "",
                ntohs(addr->sin_port));
        }
        strcat(json, "]}}");
        struct netmap nm;
        uint8_t nm_mem[4096], mem[4096];
        netmap_fixture(&nm, nm_mem, sizeof nm_mem, json, strlen(json));
        struct dns_config c;
        CHECK(!dns_config_from_netmap(&c, &nm, DNS_ACCEPT_ON, mem, sizeof mem));
        struct dns_forward route = {.resolvers = c.defaults};
        CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_UDP,
                             (struct dns_fwd_completion){.done = done, .ctx = &completions}));
        loop_drive_run(3000);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}
/* A NOERROR reply with TC set, which the forwarder keeps for a TCP client. */
static void serve_truncated(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    uint8_t p[sizeof wire];
    union sockaddr_inet src;
    socklen_t slen = sizeof src;
    CHECK(recvfrom(fd->fd, p, sizeof p, 0, &src.sa, &slen) == sizeof p);
    p[2] |= 128 | 2;
    p[3] = 0x80;
    CHECK(sendto(fd->fd, p, sizeof p, 0, &src.sa, slen) == sizeof p);
}
static void truncated_done(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    CHECK(n == sizeof wire && be16(p) == 0x1234 && (p[2] & 2) && !(p[3] & 15));
    loop_stop();
}
/* The first upstream's SERVFAIL is saved, then the second's truncated reply takes the
 * buffer. Neither has a TCP listener, so every upstream fails: the TCP client gets the
 * truncated reply, not the error. */
static void error_then_truncated(const struct sockaddr_in *servfail)
{
    truncating =
        (struct loop_fd){.fd = sock_udp_bind(AF_INET, 0), .events = EPOLLIN, .cb = serve_truncated};
    struct sockaddr_in addr;
    socklen_t len = sizeof addr;
    CHECK(truncating.fd >= 0 && !loop_add(&truncating));
    CHECK(!getsockname(truncating.fd, (struct sockaddr *)&addr, &len));
    char json[512];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1},\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"127.0.0.1:%u\"},"
        "{\"Addr\":\"127.0.0.1:%u\"}]}}",
        ntohs(servfail->sin_port), ntohs(addr.sin_port));
    struct netmap nm;
    uint8_t nm_mem[4096], mem[4096];
    netmap_fixture(&nm, nm_mem, sizeof nm_mem, json, strlen(json));
    struct dns_config c;
    CHECK(!dns_config_from_netmap(&c, &nm, DNS_ACCEPT_ON, mem, sizeof mem));
    struct dns_forward route = {.resolvers = c.defaults};
    authority_reply = AUTHORITY_FAILS;
    CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_TCP,
                         (struct dns_fwd_completion){.done = truncated_done, .ctx = NULL}));
    loop_drive_run(3000);
    loop_del(&truncating);
    close(truncating.fd);
}
int main(void)
{
    CHECK(!loop_init());
    /* The authority's UDP port, with the same TCP port held for all_refused's listener. */
    struct sockaddr_in addr;
    int refusing;
    authority = (struct loop_fd){.fd = -1, .events = EPOLLIN, .cb = serve};
    port_pair(&authority.fd, &refusing, &addr, SOCK_CLOEXEC);
    rogue.fd = sock_udp_bind(AF_INET, 0);
    CHECK(rogue.fd >= 0 && !loop_add(&authority));
    char json[512];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1},\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"127.0.0.1:%u\"}]}}",
        ntohs(addr.sin_port));
    struct netmap nm;
    uint8_t nm_mem[4096], mem[4096], out[128];
    netmap_fixture(&nm, nm_mem, sizeof nm_mem, json, strlen(json));
    struct dns_config c;
    struct dns_forward route;
    CHECK(!dns_config_from_netmap(&c, &nm, DNS_ACCEPT_ON, mem, sizeof mem));
    CHECK(dns_query(&c, wire, sizeof wire, out, sizeof out, &route) == DNS_FORWARD);
    for (authority_reply = AUTHORITY_SPOOFED_FIRST; authority_reply <= AUTHORITY_FAILS;
         authority_reply++) {
        CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_UDP,
                             (struct dns_fwd_completion){.done = done, .ctx = &completions}));
        loop_drive_run(3000);
        CHECK_INT(completions, authority_reply + 1);
    }
    large_answers(&c, &route);
    all_refused(refusing, &addr);
    error_then_truncated(&addr);
    /* All slots accept work; the ninth is rejected, and cancellation releases them. */
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_UDP,
                             (struct dns_fwd_completion){.done = done, .ctx = &completions}));
    CHECK(dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_UDP,
                        (struct dns_fwd_completion){.done = done, .ctx = &completions}) == -1);
    dns_fwd_cancel(&completions);
    CHECK(!dns_fwd_start(&c, &route, wire, sizeof wire, DNS_FWD_UDP,
                         (struct dns_fwd_completion){.done = done, .ctx = &completions}));
    dns_fwd_cancel_all();
    loop_del(&authority);
    close(authority.fd);
    close(rogue.fd);
    return 0;
}

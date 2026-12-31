/* Pin the DNS reply synthesized when the only upstream has a transport error. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/clock.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "dns/dns_fwd.h"
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct failure_case {
    const char *name;
    unsigned type, rcode;
    const uint8_t *address;
    size_t address_len;
    int *completed;
};

static void reply(void *ctx, const uint8_t *p, size_t n)
{
    struct failure_case *row = ctx;
    CHECK_ROW(row->name, n >= DNSMSG_HEADER + row->address_len);
    CHECK_INT(be16(p), 0x1234);
    CHECK_ROW(row->name, (be16(p + 2) & DNSMSG_FLAG_RCODE) == row->rcode);
    CHECK_INT(be16(p + 6), row->address_len != 0);
    if (row->address_len)
        CHECK_ROW(row->name, !memcmp(p + n - row->address_len, row->address, row->address_len));
    *row->completed = 1;
}

int main(void)
{
    /* A bound TCP port with no listener reliably refuses DoH connections. */
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof addr;
    CHECK(fd >= 0 && !bind(fd, (const struct sockaddr *)&addr, len));
    CHECK(!getsockname(fd, (struct sockaddr *)&addr, &len));
    char json[128];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1},\"DNSConfig\":{\"Resolvers\":[{\"Addr\":\"https://127.0.0.1:%u/"
        "dns-query\"}]}}",
        ntohs(addr.sin_port));
    struct netmap nm;
    uint8_t nm_mem[4096], mem[4096];
    netmap_fixture(&nm, nm_mem, sizeof nm_mem, json, strlen(json));
    struct dns_config c;
    CHECK_INT(dns_config_from_netmap(&c, &nm, DNS_ACCEPT_ON, mem, sizeof mem), 0);
    const struct dns_forward route = {.resolvers = c.defaults};
    const uint8_t via[] = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a, 0, 0, 0, 1, 10, 0, 0, 1};
    const uint8_t quad100[] = {100, 100, 100, 100};
    int completed;
    struct failure_case cases[] = {
        {"example.com", DNSMSG_TYPE_A, DNSMSG_RCODE_SERVER_FAILURE, NULL, 0, &completed},
        {"x.onion", DNSMSG_TYPE_A, DNSMSG_RCODE_NAME_ERROR, NULL, 0, &completed},
        {"b._dns-sd._udp.example.com", DNSMSG_TYPE_PTR, DNSMSG_RCODE_NAME_ERROR, NULL, 0,
         &completed},
        {"10-0-0-1-via-1", DNSMSG_TYPE_AAAA, DNSMSG_RCODE_SUCCESS, via, sizeof via, &completed},
        {"magicdns.localhost-tailscale-daemon", DNSMSG_TYPE_A, DNSMSG_RCODE_SUCCESS, quad100,
         sizeof quad100, &completed},
    };
    CHECK_INT(loop_init(), 0);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t q[DNSMSG_QUERY_MAX];
        size_t n = dnsmsg_query(q, 0x1234, cases[i].name, cases[i].type);
        CHECK_INT(dns_fwd_start(&c, &route, q, n, DNS_FWD_TCP,
                                (struct dns_fwd_completion){.done = reply, .ctx = &cases[i]}),
                  0);
        completed = 0;
        loop_drive(1000);
        CHECK_ROW(cases[i].name, completed);
    }
    dns_fwd_cancel_all();
    close(fd);
    return 0;
}

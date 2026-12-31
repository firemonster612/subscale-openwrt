/* A silent resolver raises a delayed warning. Forwarding again clears it. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/port_pair.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_os.h"
#include "health/health.h"
#include "health/health_ids.h"
#include <netinet/in.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>

static void reply(void *ctx, const uint8_t *p, size_t n)
{
    (void)p;
    CHECK_INT(n, 0);
    *(int *)ctx = 1;
}

int main(void)
{
    int tcp, udp;
    struct sockaddr_in addr;
    port_pair(&udp, &tcp, &addr, SOCK_CLOEXEC);
    CHECK(!listen(tcp, 4));
    char resolver[32];
    fmt(resolver, sizeof resolver, "127.0.0.1:%u", ntohs(addr.sin_port));

    uint32_t mem[128];
    struct dns_config c;
    CHECK(!dns_config_init(&c, mem, sizeof mem) && !dns_config_set_resolver(&c, resolver));
    c.accept_dns = DNS_ACCEPT_ON;
    struct dns_forward route = {.route = ".", .resolvers = c.defaults};
    uint8_t q[DNSMSG_QUERY_MAX];
    size_t n = dnsmsg_query(q, 1, "external.test", DNSMSG_TYPE_A);
    int completed = 0;
    const struct dns_fwd_completion completion = {.done = reply, .ctx = &completed};

    CHECK(!loop_init());
    CHECK(!dns_fwd_start(&c, &route, q, n, DNS_FWD_TCP, completion));
    loop_drive(24999);
    CHECK(completed);
    CHECK_INT(health_visible(), 0);
    loop_drive(1);
    CHECK_STR(health_arg(HEALTH_DNS_FORWARD), resolver);
    CHECK_INT(health_visible(), HEALTH_BIT(DNS_FORWARD));
    dns_os_use_config(&c);
    completed = 0;
    CHECK(!dns_fwd_start(dns_os_config(), &route, q, n, DNS_FWD_TCP, completion));
    CHECK_INT(health_visible(), 0);

    uint32_t next_mem[128];
    struct dns_config next;
    CHECK(!dns_config_init(&next, next_mem, sizeof next_mem));
    CHECK(!dns_config_set_resolver(&next, "192.0.2.1"));
    next.accept_dns = DNS_ACCEPT_ON;
    dns_os_use_config(&next);
    loop_drive(25000);
    CHECK(completed);
    CHECK_STR(health_arg(HEALTH_DNS_FORWARD), resolver);
    dns_fwd_cancel_all();
    close(udp);
    close(tcp);
    return 0;
}

/* DoH dials the next bootstrap address 300 ms after the previous one while earlier dials stall,
 * as the reference's netx.RaceDial does with dnscache's fallbackDelay. Dials are timed through
 * --wrap=conn_dial (WRAP_unit_dns_doh_stagger in mk/unit.mk) on the virtual clock. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include <sched.h>
#include <stdlib.h>

/* dns.google: two IPv4 and two IPv6 addresses. */
enum {
    BOOTSTRAP_IPS = 4
};
static uint64_t dialed_at[BOOTSTRAP_IPS + 1];
static unsigned dials;

int __real_conn_dial(struct conn *c, const struct netaddr *dst);
int __wrap_conn_dial(struct conn *c, const struct netaddr *dst)
{
    CHECK(dials <= BOOTSTRAP_IPS);
    dialed_at[dials++] = loop_now();
    return __real_conn_dial(c, dst);
}
WRAP_STUB(conn_dial);

static void unanswered(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    CHECK(!"a query over unanswered dials completed");
}
int main(void)
{
    /* Every address routes to lo, which drops the SYNs as martians: each dial stalls. */
    CHECK(!unshare(CLONE_NEWNET));
    CHECK(!system("ip link set lo up && ip route add default dev lo && "
                  "ip -6 route add default dev lo"));
    CHECK(!loop_init());
    _Alignas(uint32_t) uint8_t mem[256];
    struct dns_config config;
    CHECK(!dns_config_init(&config, mem, sizeof mem));
    CHECK(!dns_config_set_resolver(&config, "https://dns.google/dns-query"));
    static const uint8_t wire[12] = {0x12, 0x34, 1};
    uint8_t answer[DNS_FWD_PACKET];
    const struct dns_doh_request request = {
        .query = wire, .len = sizeof wire, .answer = answer, .done = unanswered};
    uint64_t start = loop_now();
    CHECK(!dns_doh_start(&config, dns_at(&config, config.defaults), &request));
    loop_drive(1000);
    CHECK(dials == BOOTSTRAP_IPS);
    for (unsigned i = 0; i < BOOTSTRAP_IPS; i++)
        CHECK(dialed_at[i] - start == i * 300);
    dns_doh_close_all();
    return 0;
}

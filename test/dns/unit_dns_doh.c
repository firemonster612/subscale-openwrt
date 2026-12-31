/* Exercise bounded DoH admission and cancellation through the public interface. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"

static void unexpected(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    CHECK(!"canceled DoH query completed");
}
static const struct dns_resolver *resolver(struct dns_config *c, const char *url)
{
    CHECK(!dns_config_init(c, c->mem, c->capacity));
    CHECK(!dns_config_set_resolver(c, url));
    return dns_at(c, c->defaults);
}
int main(void)
{
    static const uint8_t wire[12] = {0x12, 0x34, 1};
    _Alignas(uint32_t) uint8_t mem[256];
    uint8_t answer[DNS_FWD_PACKET];
    struct dns_config c;
    CHECK(!dns_config_init(&c, mem, sizeof mem));
    struct dns_doh_request request = {
        .query = wire, .len = sizeof wire, .answer = answer, .done = unexpected, .ctx = &c};
    CHECK(!loop_init());
    const char *invalid[] = {"https://unbootstrapped.invalid/query",
                             "http://127.0.0.1/query",
                             "https://user@127.0.0.1/query",
                             "https://127.0.0.1:65536/query",
                             "https://127.0.0.1/query\r\nx: injected",
                             "https://127.0.0.1:/q",
                             "https://127.0.0.1:0/q",
                             "https:///q",
                             "https://[::1/q",
                             "https://[::1]x/q",
                             "https://127.0.0.1/q#frag",
                             "ftp://127.0.0.1/q"};
    for (unsigned i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        CHECK(dns_doh_start(&c, resolver(&c, invalid[i]), &request) == -1);
    }
    const char *known[] = {"https://dns.google/dns-query",
                           "https://dns.nextdns.io/a1b2c3/device?x=1",
                           "https://dns.controld.com/resolver-id",
                           "https://freedns.controld.com/p2",
                           "https://127.0.0.1?x=1",
                           "https://[::1]:8443/q",
                           "https://127.0.0.1:443"};
    for (unsigned i = 0; i < sizeof known / sizeof *known; i++) {
        CHECK(!dns_doh_start(&c, resolver(&c, known[i]), &request));
        dns_doh_close_all();
    }
    const struct dns_resolver *r = resolver(&c, "https://127.0.0.1:1/dns-query");
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        CHECK(!dns_doh_start(&c, r, &request));
    CHECK(dns_doh_start(&c, r, &request) == -1);
    dns_doh_cancel(&c);
    request.ctx = &r;
    CHECK(!dns_doh_start(&c, r, &request));
    dns_doh_close_all();
    /* Each distinct URL has one connection; a fifth upstream cannot allocate. */
    for (unsigned i = 0; i < 5; i++) {
        char url[64];
        fmt(url, sizeof url, "https://127.0.0.1:1/%u", i);
        CHECK(dns_doh_start(&c, resolver(&c, url), &request) == (i == 4 ? -1 : 0));
    }
    dns_doh_close_all();
    return 0;
}

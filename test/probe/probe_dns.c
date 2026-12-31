/* DNS oracle adapter: MapResponse JSON, preference bytes, and a wire query. */
#include "base/bytes.h"
#include "dns/dns.h"
#include "probe.h"
#include <string.h>
static uint8_t mapmem[524288], configmem[65536], output[2048];
static struct netmap map;
void probe_dns_answer(const struct probe_req *r)
{
    size_t n, pn, qn;
    const uint8_t *json = probe_field(r, "map", &n), *prefs = probe_field(r, "prefs", &pn),
                  *q = probe_field(r, "query", &qn);
    if (!json || !prefs || pn != 2 || !q) {
        probe_err("input");
        return;
    }
    netmap_init(&map, mapmem, sizeof mapmem);
    if (netmap_feed(&map, json, n) || netmap_end(&map) < 0) {
        probe_err("netmap");
        return;
    }
    struct dns_config c;
    /* prefs[1] is the reference resolver's AcceptDNS, which ipnlocal sets from the same
     * CorpDNS preference as prefs[0]; dns_query's answers do not depend on it. */
    if (dns_config_from_netmap(&c, &map, prefs[0] ? DNS_ACCEPT_ON : DNS_ACCEPT_OFF, configmem,
                               sizeof configmem)) {
        probe_err("overflow");
        return;
    }
    c.now = 1700000000;
    size_t tn;
    const uint8_t *now = probe_field(r, "now", &tn);
    if (now && tn == 4)
        c.now = be32(now);
    struct dns_forward fwd;
    int result = dns_query(&c, q, qn, output, sizeof output, &fwd);
    if (result < 0) {
        probe_err(result == DNS_OVERFLOW ? "overflow" : "invalid");
        return;
    }
    if (result) {
        probe_hex(output, (size_t)result);
        return;
    }
    size_t used = 4, len = strlen(fwd.route);
    memcpy(output, "fwd:", 4);
    if (len + 5 > sizeof output) {
        probe_err("overflow");
        return;
    }
    memcpy(output + used, fwd.route, len);
    used += len;
    output[used++] = ':';
    for (const struct dns_resolver *s = dns_at(&c, fwd.resolvers); s; s = dns_at(&c, s->next)) {
        const char *addr = dns_str(&c, s->addr);
        len = strlen(addr);
        if (used + len + 1 > sizeof output) {
            probe_err("overflow");
            return;
        }
        memcpy(output + used, addr, len);
        used += len;
        if (s->next.off)
            output[used++] = ',';
    }
    probe_hex(output, used);
}

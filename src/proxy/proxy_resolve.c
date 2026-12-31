/* Resolve cached tailnet names, host DNS, and the selected exit node's PeerAPI DNS. */
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "dns/dns.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd.h"
#include "dns/dns_os.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proxy/proxy.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

struct proxy_dns_query {
    struct resolve_result result;
    resolve_cb done;
    void *ctx;
    struct dnsmsg_question question;
    char name[DNSMSG_NAME_MAX + 1];
    uint8_t wire[DNSMSG_QUERY_MAX], answer[DNS_FWD_PACKET];
};
static struct proxy_dns_query proxy_dns_queries[PROXY_PENDING_DIALS];
static char proxy_exit_dns[DNS_EXIT_DOH_URL_MAX];

void proxy_resolve_cancel(void *ctx)
{
    resolve_cancel(ctx);
    for (unsigned i = 0; i < PROXY_PENDING_DIALS; i++) {
        struct proxy_dns_query *q = &proxy_dns_queries[i];
        if (q->done && q->ctx == ctx) {
            dns_doh_cancel(q);
            q->done = NULL;
        }
    }
}
int proxy_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    proxy_exit_dns[0] = 0;
    if (!UTS_HAS_USEEXITNODE || !UTS_HAS_PEERAPICLIENT || !map || !prefs || !*prefs->exit_node_id)
        return 0;
    const struct nm_node *peer = dns_exit_peer(map, prefs->exit_node_id);
    (void)dns_exit_doh_url(map, peer, proxy_exit_dns);
    return 0;
}
static void complete(struct proxy_dns_query *q, int error)
{
    struct resolve_result result = q->result;
    resolve_cb done = q->done;
    void *ctx = q->ctx;
    q->done = NULL;
    done(ctx, error, &result);
}
static void query(struct proxy_dns_query *q);
static void answered(void *ctx, const uint8_t *wire, size_t n)
{
    struct proxy_dns_query *q = ctx;
    int error = n ? dnsmsg_answer(wire, n, n, &q->question, &q->result) : EHOSTUNREACH;
    if (q->question.type == DNSMSG_TYPE_A) {
        q->question.type = DNSMSG_TYPE_AAAA;
        query(q);
        return;
    }
    if (q->result.n4 || q->result.n6)
        error = 0;
    else if (!error)
        error = ENOENT;
    complete(q, error);
}
static void query(struct proxy_dns_query *q)
{
    uint8_t mem[256];
    struct dns_config config;
    size_t n = dnsmsg_query(q->wire, q->question.id, q->name, q->question.type);
    const struct dns_doh_request request = {q->wire, n, q->answer, answered, q};
    if (!n) {
        complete(q, EINVAL);
        return;
    }
    if (dns_config_init(&config, mem, sizeof mem) ||
        dns_config_set_resolver(&config, proxy_exit_dns) ||
        dns_doh_start(&config, dns_at(&config, config.defaults), &request))
        complete(q, EHOSTUNREACH);
}
void proxy_resolve(const struct socks5_addr *dst, resolve_cb cb, void *ctx)
{
    struct resolve_result result = {0};
    struct netaddr ip;
    if (!netaddr_parse(&ip, dst->host)) {
        netaddr_unmap(&ip);
        resolve_result_add(&result, &ip);
        cb(ctx, 0, &result);
        return;
    }
    if (dns_lookup(dns_os_config(), dst->host, &result)) {
        cb(ctx, 0, &result);
        return;
    }
    if (!proxy_exit_dns[0]) {
        if (resolve_start(dst->host, cb, ctx))
            cb(ctx, errno, &result);
        return;
    }
    size_t n = strlen(dst->host);
    n -= n && dst->host[n - 1] == '.';
    if (!n || n > DNSMSG_NAME_MAX) {
        cb(ctx, EINVAL, &result);
        return;
    }
    for (unsigned i = 0; i < PROXY_PENDING_DIALS; i++) {
        struct proxy_dns_query *q = &proxy_dns_queries[i];
        if (q->done)
            continue;
        memset(q, 0, sizeof *q);
        memcpy(q->name, dst->host, n);
        q->question =
            (struct dnsmsg_question){.id = (uint16_t)i, .type = DNSMSG_TYPE_A, .name = q->name};
        q->done = cb;
        q->ctx = ctx;
        query(q);
        return;
    }
    cb(ctx, ENOSPC, &result);
}

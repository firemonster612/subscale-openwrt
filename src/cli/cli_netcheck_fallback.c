/* Measure DERP over HTTPS or ICMP when STUN fails.
 * After Tailscale net/netcheck. SPDX-License-Identifier: BSD-3-Clause. */
#define _GNU_SOURCE
#include "cli/cli_netcheck_fallback.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/sock.h"
#include "derp/derp_dial.h"
#include "derp/derpconn.h"
#include "httpc/httpc.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include "outproxy/outproxy.h"
#include "proto/http1.h"
#include "proto/packet.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    HTTP_JOBS = 4,
    ICMP_TIMEOUT_MS = 1000
};
struct fallback_job {
    struct httpc exchange;
    struct derp_dial dial;
    struct derp_node node;
    const struct nm_derp_node *next_node;
    struct tls_options tls;
    unsigned sample;
    char first_dial_error[384];
    uint8_t hash[DERPCONN_CERT_HASH_SIZE], buffer[TLS_BUFFER_SIZE], tx[HTTPC_TX_SIZE];
};
struct fallback_sample {
    const struct nm_derp_node *ping_node;
    const struct nm_region *region;
    struct netaddr ping_ip;
    uint64_t ping_started;
};
static struct {
    const struct netmap *map;
    struct netcheck_result *report;
    struct loop_fd ping;
    struct loop_timer ping_timer;
    uint64_t deadline;
    unsigned active, count, next_https, pending_pings;
    magic_check_log *log;
    uint16_t ping_id;
    struct netcheck_probe probes[NETCHECK_PROBES];
    struct fallback_sample samples[NETCHECK_PROBES];
    struct fallback_job jobs[HTTP_JOBS];
} fallback;

static uint64_t measure(unsigned i, int family, uint64_t start)
{
    struct netcheck_probe *p = &fallback.probes[i];
    uint64_t us = loop_now_us() - start;
    if (!us)
        us = 1;
    if (!p->latency_us || us < p->latency_us)
        p->latency_us = (uint32_t)us;
    fallback.report->reachable |= (uint8_t)(1u << netaddr_slot(family));
    return us;
}

static void stop_if_done(void)
{
    if (!fallback.active && !fallback.pending_pings)
        loop_stop();
}

static void queue_http(struct fallback_job *job);

static void https_done(struct fallback_job *job, unsigned status, const char *error)
{
    if (status && status <= 299) {
        uint64_t start;
        int family = httpc_request_sent(&job->exchange, &start);
        measure(job->sample, family, start);
        return;
    }
    if (fallback.log) {
        const struct nm_region *region = fallback.samples[job->sample].region;
        char detail[128];
        if (status) {
            fmt(detail, sizeof detail, "unexpected status code: %u (%u %s)", status, status,
                http1_reason(status));
            error = detail;
        }
        fallback.log("[v1] netcheck: measuring HTTPS latency of %s (%lld): %s",
                     netmap_string(fallback.map, region->code), (long long)region->region_id,
                     error);
    }
}

static void http_done(void *ctx, unsigned status, const char *error)
{
    struct fallback_job *job = ctx;
    fallback.active--;
    https_done(job, status, error);
    queue_http(job);
    stop_if_done();
}

static uint32_t time_left(void)
{
    uint64_t now = loop_now();
    return now < fallback.deadline ? (uint32_t)(fallback.deadline - now) : 0;
}

static int dial_next_node(struct fallback_job *job);

static int start_https(struct fallback_job *job, int fd)
{
    if (derpconn_tls_options(&job->tls, &job->node, job->hash)) {
        close(fd);
        return -1;
    }
    const struct httpc_handler handler = {.done = http_done, .ctx = job};
    const struct httpc_request request = {
        .host = job->node.hostname,
        .https = 1,
        .port = derp_node_port(&job->node),
        .connected_proxy = job->dial.proxy,
        .head = {.method = "GET", .target = "/derp/latency-check", .host = job->node.hostname},
        .tls_options = &job->tls,
        .timeouts.total_ms = time_left()};
    return httpc_start_connected(&job->exchange, &request, &handler, job->buffer, job->tx, fd);
}

static void https_dial_done(void *ctx, int fd, int error)
{
    struct fallback_job *job = ctx;
    if (error) {
        if (!*job->first_dial_error) {
            char detail[sizeof job->first_dial_error];
            const char *text = derp_dial_error_detail(&job->dial, detail, sizeof detail);
            fmt(job->first_dial_error, sizeof job->first_dial_error, "dialRegion(%lld): %s",
                (long long)fallback.samples[job->sample].region->region_id, text);
        }
        if (dial_next_node(job))
            return;
        http_done(job, 0, job->first_dial_error);
    } else if (!time_left()) {
        close(fd);
        http_done(job, 0, "context deadline exceeded");
    } else if (start_https(job, fd))
        http_done(job, 0, "TLS handshake failed");
}

static int dial_next_node(struct fallback_job *job)
{
    const struct netmap *m = fallback.map;
    while (job->next_node && time_left()) {
        const struct nm_derp_node *n = job->next_node;
        job->next_node = netmap_next(m, n);
        if (n->stun_only)
            continue;
        job->node = (struct derp_node){
            .hostname = netmap_string(m, n->hostname),
            .ipv4 = netmap_string(m, n->ipv4),
            .ipv6 = netmap_string(m, n->ipv6),
            .certname = netmap_string(m, n->certname),
            .port = n->derp_port > 0 && n->derp_port <= UINT16_MAX ? (uint16_t)n->derp_port : 0,
            .insecure_for_tests = n->insecure};
        const struct outproxy *proxy;
        if (outproxy_select(job->node.hostname, DERPCONN_PORT, OUTPROXY_DERP, &proxy))
            continue;
        derp_dial_start(&job->dial, &job->node, fallback.deadline, proxy, https_dial_done, job);
        return 1;
    }
    return 0;
}

static void queue_http(struct fallback_job *job)
{
    while (fallback.next_https < fallback.count && time_left()) {
        job->sample = fallback.next_https++;
        job->first_dial_error[0] = 0;
        job->next_node = fallback.samples[job->sample].ping_node;
        if (dial_next_node(job)) {
            fallback.active++;
            return;
        }
    }
}

static void ping_timeout(struct loop_timer *timer)
{
    (void)timer;
    loop_close(&fallback.ping);
    fallback.pending_pings = 0;
    stop_if_done();
}

static void ping_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    for (unsigned i = 0; i < NETCHECK_PROBES && fallback.pending_pings; i++) {
        uint8_t packet[PACKET_IP4_HEADER_MAX + PACKET_ICMP_ECHO_SIZE];
        union sockaddr_inet source;
        socklen_t size = sizeof source;
        ssize_t n = recvfrom(io->fd, packet, sizeof packet, MSG_TRUNC, &source.sa, &size);
        if (n <= 0)
            return;
        const uint8_t *id =
            (size_t)n <= sizeof packet ? packet_icmp_echo_reply(packet, (size_t)n, AF_INET) : NULL;
        if (!id || be16(id) != fallback.ping_id)
            continue;
        unsigned index = be16(id + 2);
        if (index >= fallback.count || !fallback.samples[index].ping_started)
            continue;
        struct netaddr addr = netaddr_from_sockaddr(&source);
        if (!netaddr_ip_equal(&addr, &fallback.samples[index].ping_ip))
            continue;
        uint64_t us = measure(index, AF_INET, fallback.samples[index].ping_started);
        if (fallback.log) {
            const struct nm_region *region = fallback.samples[index].region;
            char duration[FMT_DURATION_MAX];
            fmt_duration(duration, sizeof duration, (int64_t)us * 1000);
            fallback.log("[v1] ICMP latency of %s (%lld): %s",
                         netmap_string(fallback.map, region->code), (long long)region->region_id,
                         duration);
        }
        fallback.samples[index].ping_started = 0;
        fallback.report->icmp_v4 = 1;
        fallback.pending_pings--;
    }
    if (!fallback.pending_pings) {
        loop_timer_stop(&fallback.ping_timer);
        ping_timeout(NULL);
    }
}

static void ping_one(unsigned i)
{
    struct fallback_sample *s = &fallback.samples[i];
    const struct nm_derp_node *n = s->ping_node;
    if (!n->stun_target_port)
        return;
    struct nm_str field = n->stun_test_ip.len ? n->stun_test_ip : n->ipv4;
    if (netaddr_parse(&s->ping_ip, netmap_string(fallback.map, field)) ||
        s->ping_ip.family != AF_INET)
        return;
    uint8_t id[PACKET_ICMP_ECHO_ID_SIZE], echo[PACKET_ICMP_ECHO_SIZE];
    put_be16(id, fallback.ping_id);
    put_be16(id + 2, (uint16_t)i);
    packet_icmp_echo(echo, AF_INET, id);
    union sockaddr_inet to;
    socklen_t length = netaddr_sockaddr(&s->ping_ip, &to);
    if (sendto(fallback.ping.fd, echo, sizeof echo, 0, &to.sa, length) == PACKET_ICMP_ECHO_SIZE) {
        s->ping_started = loop_now_us();
        fallback.pending_pings++;
    }
}

static void start_pings(void)
{
    if (!fallback.count)
        return;
    if (fallback.log)
        fallback.log("UDP is blocked, trying ICMP");
    fallback.ping = (struct loop_fd){
        .fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP),
        .events = EPOLLIN,
        .cb = ping_ready};
    if (fallback.ping.fd < 0)
        return;
    (void)sock_set_mark(fallback.ping.fd, SOCK_BYPASS_MARK);
    if (loop_add(&fallback.ping)) {
        loop_close(&fallback.ping);
        return;
    }
    random_bytes(&fallback.ping_id, sizeof fallback.ping_id);
    for (unsigned i = 0; i < fallback.count; i++)
        ping_one(i);
    if (fallback.pending_pings) {
        uint32_t ms = time_left();
        fallback.ping_timer.cb = ping_timeout;
        loop_timer_set(&fallback.ping_timer, ms < ICMP_TIMEOUT_MS ? ms : ICMP_TIMEOUT_MS);
    } else
        loop_close(&fallback.ping);
}
static void collect(const struct netmap *m)
{
    for (const struct nm_region *g = netmap_regions(m); g; g = netmap_next(m, g)) {
        if (g->avoid || g->no_measure || fallback.count == NETCHECK_PROBES)
            continue;
        const struct nm_derp_node *first = netmap_first(m, g->nodes);
        for (const struct nm_derp_node *n = first; n; n = netmap_next(m, n)) {
            if (n->stun_only)
                continue;
            unsigned i = fallback.count++;
            fallback.probes[i].region = netmap_u16(g->region_id);
            fallback.samples[i] = (struct fallback_sample){.ping_node = first, .region = g};
            break;
        }
    }
}

static void apply_latencies(struct netcheck_result *r)
{
    for (size_t i = 0; i < r->nprobes; i++)
        if (r->probes[i].sent)
            r->can_send |= (uint8_t)(1u << netaddr_slot(r->probes[i].to.family));
    r->probes = fallback.probes;
    r->nprobes = fallback.count;
}

void cli_netcheck_fallback(const struct netmap *map, struct netcheck_result *r, uint64_t deadline,
                           magic_check_log *log)
{
    if (r->global[NETADDR_V4].family || r->global[NETADDR_V6].family)
        return;
    memset(&fallback, 0, (size_t)((char *)fallback.jobs - (char *)&fallback));
    fallback.deadline = deadline;
    fallback.map = map;
    fallback.report = r;
    fallback.log = log;
    if (!time_left())
        return;
    collect(map);
    if (log && fallback.count)
        log("netcheck: UDP is blocked, trying HTTPS");
    if (UTS_HAS_UDPTRANSPORT)
        start_pings();
    for (unsigned i = 0; i < HTTP_JOBS; i++)
        queue_http(&fallback.jobs[i]);
    if (fallback.active || fallback.pending_pings)
        (void)loop_run();
    for (unsigned i = 0; i < HTTP_JOBS; i++) {
        derp_dial_cancel(&fallback.jobs[i].dial);
        httpc_cancel(&fallback.jobs[i].exchange);
    }
    if (fallback.pending_pings) {
        loop_timer_stop(&fallback.ping_timer);
        loop_close(&fallback.ping);
    }
    if (fallback.count)
        apply_latencies(r);
}

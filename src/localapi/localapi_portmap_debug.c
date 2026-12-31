/* Stream a dedicated portmapper's diagnostics without changing the daemon mapping. */
#include "base/flag.h"
#include "base/flag_duration.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "os/netmon.h"
#include "portmap/portmap.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct debug_portmap_job {
    struct localapi_req *request;
    struct loop_timer timer;
    int fd;
    uint8_t active, probed, overridden, ready;
};
static struct debug_portmap_job debug_portmap_jobs[PORTMAP_DIAGNOSTICS];

static size_t wait_piece(struct localapi_req *r, char *out, size_t cap)
{
    (void)r;
    (void)out;
    (void)cap;
    return LOCALAPI_STREAM_WAIT;
}

static void log_line(struct debug_portmap_job *job, const char *line)
{
    if (job->request)
        localapi_stream_write(job->request, line, strlen(line));
}

static void trace(void *ctx, const char *text, size_t len)
{
    struct debug_portmap_job *job = ctx;
    if (job->request)
        localapi_stream_write(job->request, text, len);
}

static void finish(struct debug_portmap_job *job)
{
    loop_timer_stop(&job->timer);
    if (job->active) {
        portmap_diagnostic_stop(job);
        return;
    }
    struct localapi_req *r = job->request;
    job->request = NULL;
    if (r)
        localapi_stream_end(r);
}

static void cancel(void *request)
{
    for (unsigned i = 0; i < PORTMAP_DIAGNOSTICS; i++) {
        struct debug_portmap_job *job = &debug_portmap_jobs[i];
        if (job->request == request) {
            job->request = NULL;
            finish(job);
            return;
        }
    }
}

static void mapped(void *ctx, int error, const struct netaddr *external)
{
    struct debug_portmap_job *job = ctx;
    if (error == ECANCELED) {
        close(job->fd);
        job->active = 0;
        finish(job);
        return;
    }
    if (!external)
        return;
    char addr[NETADDR_PORT_TEXT_MAX], line[256];
    netaddr_format_port(external, addr, sizeof addr);
    fmt(line, sizeof line, "portmapping changed.\nhave mapping: true\ncb: mapping: %s\n", addr);
    log_line(job, line);
    finish(job);
}

static void gateway(void *ctx, const struct netaddr *gw, const struct netaddr *self)
{
    struct debug_portmap_job *job = ctx;
    job->ready = 1;
    char a[NETADDR_TEXT_MAX], b[NETADDR_TEXT_MAX], line[256];
    netaddr_format(gw, a, sizeof a);
    netaddr_format(self, b, sizeof b);
    if (!job->overridden) {
        fmt(line, sizeof line, "monitor: monitor: gateway and self IP changed: gw=%s self=%s\n", a,
            b);
        log_line(job, line);
    }
    fmt(line, sizeof line, "gw=%s; self=%s\n", a, b);
    log_line(job, line);
}

static void probed(void *ctx, int error, struct portmap_probe p)
{
    struct debug_portmap_job *job = ctx;
    if (!job->request)
        return;
    job->probed = 1;
    if (error) {
        if (!job->ready) {
            char state[1024], line[1100];
            netmon_format_state(state, sizeof state);
            fmt(line, sizeof line, "no gateway or self IP; %s\n", state);
            log_line(job, line);
        } else
            log_line(job,
                     error == ENOTSUP ? "error in Probe: port mapping is disabled\n"
                                      : "error in Probe: context deadline exceeded\n");
        finish(job);
        return;
    }
    char line[128];
    fmt(line, sizeof line, "Probe: {PCP:%s PMP:%s UPnP:%s}\n",
        p.protocols & PORTMAP_PCP ? "true" : "false", p.protocols & PORTMAP_PMP ? "true" : "false",
        p.protocols & PORTMAP_UPNP ? "true" : "false");
    log_line(job, line);
    if (!p.protocols) {
        log_line(job, "no portmapping services available\n");
        finish(job);
    } else
        log_line(job, "no mapping\n");
}

static void timeout(struct loop_timer *t)
{
    struct debug_portmap_job *job = container_of(t, struct debug_portmap_job, timer);
    log_line(job,
             job->probed ? "serveDebugPortmap: context done: context deadline exceeded\n"
                         : "error in Probe: context deadline exceeded\n");
    finish(job);
}

static struct debug_portmap_job *free_job(void)
{
    for (unsigned i = 0; i < PORTMAP_DIAGNOSTICS; i++)
        if (!debug_portmap_jobs[i].active)
            return &debug_portmap_jobs[i];
    return NULL;
}

void localapi_serve_debug_portmap(struct localapi_req *r)
{
    char duration[LOCALAPI_QUERY_MAX], type[LOCALAPI_QUERY_MAX], addresses[LOCALAPI_QUERY_MAX];
    char log_http[LOCALAPI_QUERY_MAX];
    (void)localapi_form_value(r, "duration", duration, sizeof duration);
    (void)localapi_form_value(r, "type", type, sizeof type);
    (void)localapi_form_value(r, "gateway_and_self", addresses, sizeof addresses);
    int64_t ns;
    char error[8 * LOCALAPI_QUERY_MAX + 64];
    if (flag_duration_parse_error(duration, &ns, error, sizeof error)) {
        localapi_reply_error(r, 400, error);
        return;
    }
    struct portmap_diagnostic options = {
        .ready = gateway, .probe = probed, .mapped = mapped, .log = trace};
    int log = 0;
    (void)localapi_form_value(r, "log_http", log_http, sizeof log_http);
    (void)flag_parse_bool(log_http, &log);
    options.log_http = (uint8_t)log;
    if (!*type)
        options.protocols = PORTMAP_ALL;
    else if (!strcmp(type, "upnp"))
        options.protocols = PORTMAP_UPNP;
    else if (!strcmp(type, "pmp"))
        options.protocols = PORTMAP_PMP;
    else if (!strcmp(type, "pcp"))
        options.protocols = PORTMAP_PCP;
    if (!options.protocols) {
        localapi_reply_error(r, 400, "unknown portmap debug type");
        return;
    }
    const struct netmap *map = ipn_netmap();
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    if (netmap_node_has_cap(map, self, "debug-disable-upnp"))
        options.protocols &= ~(unsigned)PORTMAP_UPNP;
    char *slash = strchr(addresses, '/');
    if (slash) {
        *slash++ = 0;
        /* The reference's netip.MustParseAddr accepts an IPv6 zone; the probe does not use it. */
        const char *zone;
        if (netaddr_parse_zone(&options.gateway, addresses, &zone) ||
            netaddr_parse_zone(&options.self, slash, &zone)) {
            localapi_reply_error(r, 400, "invalid gateway_and_self");
            return;
        }
    }
    struct debug_portmap_job *job = free_job();
    if (!job) {
        localapi_reply_error(r, 503, "too many portmap diagnostics");
        return;
    }
    int fd = sock_udp_bind(AF_INET, 0);
    union sockaddr_inet sa;
    socklen_t len = sizeof sa;
    if (fd < 0 || getsockname(fd, &sa.sa, &len)) {
        if (fd >= 0)
            close(fd);
        localapi_reply_error(r, 500, "cannot create portmap probe socket");
        return;
    }
    *job = (struct debug_portmap_job){.request = r,
                                      .timer.cb = timeout,
                                      .fd = fd,
                                      .active = 1,
                                      .overridden = options.gateway.family != 0};
    options.ctx = job;
    localapi_defer(r, cancel);
    localapi_stream_begin(r, wait_piece, "text/plain");
    loop_timer_set(&job->timer, ns > 0 ? (uint64_t)(ns / 1000000) : 0);
    if (portmap_diagnostic_start(netaddr_from_sockaddr(&sa).port, &options)) {
        log_line(job, "error in Probe: portmapper unavailable\n");
        close(fd);
        job->active = 0;
        finish(job);
    }
}

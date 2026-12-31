/* Drive the public portmapper on a real gateway; stdin q requests deletion. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/memory.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "base/parse.h"
#include "base/sock.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "portmap/portmap_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static bool reject_port;
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (reject_port && addr->sa_family == AF_INET &&
        ((const struct sockaddr_in *)(const void *)addr)->sin_port == htons(12345)) {
        errno = EADDRINUSE;
        return -1;
    }
    return (int)syscall(SYS_bind, fd, addr, len);
}

static struct loop_fd input;
static struct loop_timer deadline;
static int failed, use_magic, probe_only;
static char netinfo[TAILCFG_NETINFO_JSON_MAX];
static void recv_packet(const struct magic_src *src, uint8_t *p, size_t n)
{
    (void)src;
    (void)p;
    (void)n;
}
static void netinfo_changed(const char *json)
{
    strcpy(netinfo, json);
    fd_printf(1, "NETINFO %s\n", json);
}
static void derps_changed(unsigned n)
{
    (void)n;
}
static void endpoints_changed(const struct tailcfg_endpoint *eps, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (eps[i].type != TAILCFG_ENDPOINT_PORTMAPPED)
            continue;
        char ip[NETADDR_TEXT_MAX];
        netaddr_format(&eps[i].addr, ip, sizeof ip);
        fd_printf(1, "MAGIC %s %u %u %s\n", ip, eps[i].addr.port, eps[i].type, netinfo);
        return;
    }
    fd_printf(1, "MAGIC NONE 0 0 %s\n", netinfo);
}
static uint64_t clock_offset;
/* Override only in this test executable. Protocol code still uses loop_now;
 * advancing the OS-clock seam exercises the production renewal timers. */
int clock_gettime(clockid_t id, struct timespec *t)
{
#ifdef SYS_clock_gettime
    int rc = (int)syscall(SYS_clock_gettime, id, t);
#else
    int rc = (int)syscall(SYS_clock_gettime64, id, t);
#endif
    if (!rc && id == CLOCK_MONOTONIC)
        t->tv_sec += (time_t)clock_offset;
    return rc;
}

static void probed(int error, struct portmap_probe p);
static unsigned answered(struct portmap_probe p, unsigned protocol)
{
    return (p.protocols & protocol) != 0;
}
static void changed(int error, const struct netaddr *external)
{
    if (error == ECANCELED) {
        fd_printf(1, "STOPPED\n");
        loop_stop();
        return;
    }
    if (error == ENETRESET) {
        fd_printf(1, "WITHDRAWN\n");
        return;
    }
    if (error) {
        fd_printf(1, "ERROR %d\n", error);
        return;
    }
    if (!external) {
        probed(0, portmap_probe_result());
        return;
    }
    char ip[NETADDR_TEXT_MAX];
    netaddr_format(external, ip, sizeof ip);
    struct portmap_probe p = portmap_probe_result();
    fd_printf(1, "MAP %s %u %u %u %u\n", ip, external->port, answered(p, PORTMAP_UPNP),
              answered(p, PORTMAP_PMP), answered(p, PORTMAP_PCP));
}
static void probed(int error, struct portmap_probe p)
{
    fd_printf(1, "PROBE %d %u %u %u\n", error, answered(p, PORTMAP_UPNP), answered(p, PORTMAP_PMP),
              answered(p, PORTMAP_PCP));
}
static void on_input(struct loop_fd *f, uint32_t events)
{
    (void)events;
    static char line[64];
    static size_t used;
    char c;
    if (read(f->fd, &c, 1) <= 0) {
        if (use_magic)
            loop_stop();
        else
            portmap_stop();
        return;
    }
    if (c == '\n') {
        if (used == 1 && line[0] == 'q') {
            if (use_magic)
                loop_stop();
            else
                portmap_stop();
        } else if (used == 1 && (line[0] == 'r' || line[0] == 'l') && use_magic) {
            reject_port = line[0] == 'r';
            const struct netlink_change change = {.rebind = reject_port, .any_up = true};
            magic_network_change(&change);
            uint16_t ports[2];
            magic_ports(ports);
            fd_printf(1, "BOUND %u\n", ports[0]);
        } else if (used == 1 && line[0] == 'p') {
            portmap_probe_start(probed);
        } else if (used > 2 && line[0] == 't' && line[1] == ' ') {
            uint64_t seconds;
            if (parse_u64(line + 2, used - 2, 10, &seconds) || seconds > 86400) {
                failed = 1;
                loop_stop();
                return;
            }
            clock_offset += seconds;
            loop_timer_set(&deadline, 30000);
        }
        used = 0;
    } else if (used < sizeof line)
        line[used++] = c;
    else {
        failed = 1;
        loop_stop();
    }
}
static void timeout(struct loop_timer *t)
{
    (void)t;
    failed = 1;
    loop_stop();
}
static unsigned trace_completions;
static void trace_mapped(void *ctx, int error, const struct netaddr *external)
{
    (void)ctx;
    CHECK(error == ECANCELED && !external);
    trace_completions++;
    loop_stop();
}
static void trace_stop(void *ctx, const char *text, size_t len)
{
    const char prefix[] = "portmapper: response[";
    if (len < sizeof prefix - 1 || memcmp(text, prefix, sizeof prefix - 1))
        return;
    portmap_diagnostic_stop(ctx);
    CHECK(trace_completions == 0);
}
static int trace_stop_check(void)
{
    const struct portmap_diagnostic options = {
        .protocols = PORTMAP_UPNP, .log_http = 1, .log = trace_stop, .mapped = trace_mapped};
    if (portmap_diagnostic_start(12345, &options))
        return 1;
    loop_drive_run(5000);
    CHECK(trace_completions == 1);
    return failed;
}
static void netcheck_finish(struct loop_timer *t)
{
    (void)t;
    loop_stop();
}
static void netcheck_report(const struct netcheck_result *result, void *ctx)
{
    (void)ctx;
    CHECK(result->portmap);
    probed(0, *result->portmap);
    deadline.cb = netcheck_finish;
    loop_timer_set(&deadline, 500);
}
static int netcheck_check(void)
{
    static struct netmap map;
    static uint8_t arena[8192];
    netmap_init(&map, arena, sizeof arena);
    magic_check_start(&map, MAGIC_CHECK_FULL, netcheck_report, NULL, NULL);
    loop_drive_run(5000);
    magic_close();
    return failed;
}
static int ssdp_order_check(void)
{
    static struct portmap_state state;
    const char roots[] = {'a', 'b', 'a'};
    for (unsigned i = 0; i < sizeof roots; i++) {
        char response[256];
        size_t n =
            fmt(response, sizeof response,
                "HTTP/1.1 200 OK\r\nLocation: http://10.77.0.1:1234/%c\r\n"
                "Server: IGD fixture\r\n"
                "USN: uuid:fixture::urn:schemas-upnp-org:device:InternetGatewayDevice:%u\r\n\r\n",
                roots[i], i ? 2u : 1u);
        struct portmap_meta m;
        CHECK(!portmap_ssdp_parse((const uint8_t *)response, n, &m));
        portmap_ssdp(&state, &m, (const uint8_t *)response, n);
    }
    CHECK(state.nmeta == 2);
    CHECK_STR(state.upnp.metas[0].location, "http://10.77.0.1:1234/a");
    return 0;
}
/* A pipe is the XML trust boundary for the fixture and sanitizer checks. */
static int xml_input(void)
{
    static struct portmap_state p;
    if (portmap_url(&p.root, "http://10.77.0.1:1234/dir/root.xml", NULL))
        return 2;
    for (;;) {
        ssize_t n = read(0, p.upnp.body + p.upnp.body_len, sizeof p.upnp.body - p.upnp.body_len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return 2;
        if (!n)
            break;
        p.upnp.body_len += (size_t)n;
        if (p.upnp.body_len > PORTMAP_XML_MAX)
            return 1;
    }
    p.upnp.body[p.upnp.body_len] = 0;
    if (portmap_igd_root(p.upnp.body, p.upnp.body_len, &p.root, &p.upnp.device))
        return 1;
    fd_printf(1, "XML %u %s\n", p.upnp.device.n, p.upnp.device.services[0].url.path);
    return 0;
}
int main(int argc, char **argv)
{
    (void)prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    if (argc == 2 && !strcmp(argv[1], "-trace-stop"))
        return loop_init() || trace_stop_check();
    if (argc == 2 && !strcmp(argv[1], "-netcheck"))
        return loop_init() || netcheck_check();
    if (argc == 2 && !strcmp(argv[1], "-ssdp-order"))
        return ssdp_order_check();
    if (argc == 2 && !strcmp(argv[1], "-xml"))
        return xml_input();
    use_magic = argc == 2 && !strcmp(argv[1], "-magic");
    probe_only = argc == 2 && !strcmp(argv[1], "-probe");
    if (argc == 2 && !use_magic && !probe_only)
        return 2;
    if (loop_init())
        return 1;
    input = (struct loop_fd){.fd = 0, .events = EPOLLIN, .cb = on_input};
    deadline.cb = timeout;
    if (loop_add(&input))
        return 1;
    if (use_magic) {
        static const struct magic_cb cb = {recv_packet, endpoints_changed, netinfo_changed,
                                           derps_changed, .ports = NULL};
        static struct netmap nm;
        static uint8_t arena[8192];
        static const char map[] = "{\"Node\":{\"ID\":1},\"DERPMap\":{\"Regions\":{}}}";
        const struct node_private priv = {{1}};
        netmap_init(&nm, arena, sizeof arena);
        if (netmap_feed(&nm, (const uint8_t *)map, sizeof map - 1) || netmap_end(&nm) != 1 ||
            magic_init(12345, &cb))
            return 1;
        magic_set_config(&priv, &nm);
    } else if (portmap_start(probe_only ? 0 : 12345, changed))
        return 1;
    loop_timer_set(&deadline, 30000);
    fd_printf(1, "STATE %zu probe=%zu url=%zu meta=%zu service=%zu\n", sizeof(struct portmap_state),
              sizeof(struct portmap_probe), sizeof(struct portmap_url), sizeof(struct portmap_meta),
              sizeof(struct portmap_service));
    if (loop_run())
        return 1;
    if (use_magic) {
        magic_close();
        fd_printf(1, "STOPPED\n");
    }
    if (test_memory_report())
        return 1;
    return failed;
}

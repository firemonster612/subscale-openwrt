/* Resolve through public callbacks, real UDP and an in-process DNS authority. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "resolve_authority.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static char config[256], hostfile[256];
static unsigned completed, waiting;
struct expected {
    int error;
    unsigned v4, v6;
};
static void result(void *ctx, int error, const struct resolve_result *r)
{
    const struct expected *want = ctx;
    CHECK(error == want->error);
    CHECK(r->n4 == want->v4 && r->n6 == want->v6);
    if (r->n4) {
        CHECK(r->v4[0].family == AF_INET);
        CHECK(r->v4[0].ip[0] == 192 && r->v4[0].ip[3] == 1);
    }
    if (r->n6) {
        CHECK(r->v6[0].family == AF_INET6);
        CHECK(r->v6[0].ip[0] == 0x20 && r->v6[0].ip[15] == 1);
    }
    completed++;
    if (waiting && !--waiting)
        loop_stop();
}
/* s resolves within resolve_start, as a literal or a hosts entry does, to error or to v4 and v6
 * addresses. */
static void resolves_at_once(const char *s, int error, unsigned v4, unsigned v6)
{
    struct expected want = {.error = error, .v4 = v4, .v6 = v6};
    unsigned before = completed;
    CHECK(resolve_start(s, result, &want) == 0);
    CHECK_INT(completed, before + 1);
}
/* s resolves through the authority, later, to error or to v4 and v6 addresses. */
static void resolves(const char *s, int error, unsigned v4, unsigned v6)
{
    struct expected want = {.error = error, .v4 = v4, .v6 = v6};
    unsigned before = completed;
    CHECK(resolve_start(s, result, &want) == 0);
    CHECK_INT(completed, before);
    waiting = 1;
    loop_drive_run(70000);
    CHECK_INT(completed, before + 1);
}
static void server(struct loop_fd *fd, const char *ip)
{
    fd->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(fd->fd >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(53)};
    CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    CHECK(bind(fd->fd, (struct sockaddr *)&a, sizeof a) == 0);
    fd->cb = resolve_authority_serve;
    fd->events = EPOLLIN;
    CHECK(loop_add(fd) == 0);
}
static void server6(void)
{
    resolve_authority_dns6.fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(resolve_authority_dns6.fd >= 0);
    struct sockaddr_in6 a = {
        .sin6_family = AF_INET6, .sin6_port = htons(53), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    CHECK(bind(resolve_authority_dns6.fd, (struct sockaddr *)&a, sizeof a) == 0);
    resolve_authority_dns6.cb = resolve_authority_serve;
    resolve_authority_dns6.events = EPOLLIN;
    CHECK(loop_add(&resolve_authority_dns6) == 0);
}
static void scoped_server_test(void)
{
    server6();
    char text[128];
    unsigned scope = if_nametoindex("lo");
    CHECK(scope);
    const char *zones[] = {"lo", text};
    fmt(text, sizeof text, "%u", scope);
    for (unsigned i = 0; i < 2; i++) {
        char directive[128];
        fmt(directive, sizeof directive, "nameserver ::1%%%s\n", zones[i]);
        write_file(config, directive);
        CHECK(resolve_init(config, hostfile) == 0);
        resolves("scope.test", 0, 1, 1);
    }
    loop_del(&resolve_authority_dns6);
    close(resolve_authority_dns6.fd);
    write_file(config, "nameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
}
/* Keep one old query alive across a reload, including its search and AAAA steps. */
static void reload_test(void)
{
    server6();
    write_file(config, "nameserver 127.0.0.1\nsearch old older\noptions ndots:15\n");
    CHECK(resolve_init(config, hostfile) == 0);
    write_file(config, "nameserver ::1\nsearch new\n");
    resolves("cached.test.", 0, 1, 1);
    struct expected want = {0, 1, 1};
    unsigned before = completed;
    CHECK(resolve_start("snapshot", result, &want) == 0);
    test_clock_skip(5100);
    CHECK(resolve_start("newquery", result, &want) == 0);
    waiting = 2;
    loop_drive_run(70000);
    CHECK_INT(completed, before + 2);
    loop_del(&resolve_authority_dns6);
    close(resolve_authority_dns6.fd);
}
static void defaults_test(void)
{
    server6();
    CHECK(unlink(config) == 0);
    struct utsname saved;
    CHECK(uname(&saved) == 0);
    CHECK(sethostname("router.fallback.lan", 19) == 0);
    CHECK(resolve_init(config, hostfile) == 0);
    const char *names[] = {"router.fallback.lan"};
    resolve_authority_search_names = names;
    resolve_authority_search_count = 1;
    resolve_authority_search_queries = 0;
    resolves("router", 0, 1, 1);
    CHECK(resolve_authority_search_queries == 2);
    resolve_authority_search_names = NULL;
    CHECK(sethostname(saved.nodename, strlen(saved.nodename)) == 0);
    resolves("fallback4.test.", 0, 1, 1);
    /* SERVFAIL from IPv4 forces both families to try the IPv6 default. */
    resolves("fallback6.test.", 0, 1, 1);
    write_file(config, "nameserver ::1\n");
    test_clock_skip(5100);
    resolves("newquery.new.", 0, 1, 1);
    write_file(config, "nameserver invalid\n");
    CHECK(resolve_init(config, hostfile) == 0);
    resolves("fallback6.test.", 0, 1, 1);
    loop_del(&resolve_authority_dns6);
    close(resolve_authority_dns6.fd);
    write_file(config, "nameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
}
static void search_check(const char *directives, const char *host, const char *const *names,
                         unsigned count, unsigned code)
{
    char text[1024] = "nameserver 127.0.0.1\n";
    CHECK(strlen(directives) + strlen(text) < sizeof text);
    strcat(text, directives);
    write_file(config, text);
    CHECK(resolve_init(config, hostfile) == 0);
    resolve_authority_search_names = names;
    resolve_authority_search_count = count;
    resolve_authority_search_queries = resolve_authority_search_retries = 0;
    resolve_authority_search_code = code;
    resolves(host, 0, 1, 1);
    CHECK(resolve_authority_search_queries == count * 2);
    resolve_authority_search_names = NULL;
}
static void search_test(void)
{
    const char *single[] = {"router.missing", "router.lan", "router"};
    search_check("search missing lan\n", "router", single, 3, 3);
    const char *dotted[] = {"node.test", "node.test.missing", "node.test.lan"};
    search_check("search missing lan\n", "node.test", dotted, 3, 0);
    const char *search_first[] = {"node.test.missing", "node.test.lan", "node.test"};
    search_check("search missing lan\noptions rotate ndots:5 timeout:1\n", "node.test",
                 search_first, 3, 3);
    const char *zero[] = {"router", "router.lan"};
    search_check("search lan\noptions ndots:-1\n", "router", zero, 2, 0);
    const char *clamped[] = {"a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p",
                             "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.lan"};
    search_check("search lan\noptions ndots:999999999999999999999999\n", clamped[0], clamped, 2, 3);
    const char *rooted[] = {"node.test"};
    search_check("search missing lan\noptions ndots:15\n", "node.test.", rooted, 1, 3);
    const char *domain[] = {"router.lan"};
    search_check("search ignored\ndomain lan other\n", "router", domain, 1, 3);
    const char *six[] = {"router.one",  "router.two", "router.three", "router.four",
                         "router.five", "router.six", "router"};
    search_check("domain ignored\nsearch one two three four five six seven\n", "router", six, 7, 3);
    const char *fallback[] = {"router.bad", "router.lan"};
    search_check("search bad lan\n", "router", fallback, 2, 2);
    char directives[600] = "search ", suffix[254], candidate[254] = "x.";
    for (unsigned i = 0; i < 253; i++)
        suffix[i] = i % 2 ? '.' : 'a';
    suffix[253] = 0;
    strcat(directives, suffix);
    strcat(directives, " ");
    suffix[251] = 0;
    strcat(directives, suffix);
    strcat(directives, " lan\n");
    strcat(candidate, suffix);
    const char *long_search[] = {candidate, "x.lan"};
    search_check(directives, "x", long_search, 2, 3);
    unsigned before = resolve_authority_requests;
    resolves("truncated.test", EMSGSIZE, 0, 0);
    CHECK(resolve_authority_requests == before + 2);
    write_file(config, "nameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
}
int main(void)
{
    CHECK(loop_init() == 0);
    close(scratch_file(config, sizeof config, "resolv"));
    close(scratch_file(hostfile, sizeof hostfile, "hosts"));
    write_file(config, "# ignored\nnameserver 127.0.0.1 # test authority\n");
    write_file(hostfile,
               "192.0.2.1 canonical HostAlias host.test # comment\n"
               "2001:db8::1 hostalias HOST.TEST.\n");
    resolve_set_paths(config, hostfile);
    server(&resolve_authority_dns, "127.0.0.1");
    server(&resolve_authority_silent, "127.0.0.2");
    resolves("lazy.test.", 0, 1, 1);
    write_file(config, "nameserver fe80::1\nnameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
    resolves("connect-failover.test.", 0, 1, 1);
    write_file(config, "nameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
    resolve_authority_requests = 0;
    resolves_at_once("192.0.2.1", 0, 1, 0);
    resolves_at_once("2001:db8::1", 0, 0, 1);
    resolves_at_once("HOSTALIAS", 0, 1, 1);
    /* A name with a dot matches with or without the root. */
    resolves_at_once("Host.Test.", 0, 1, 1);
    CHECK(resolve_authority_requests == 0);
    reload_test();
    defaults_test();
    scoped_server_test();
    resolves("spoof.test", 0, 1, 1);
    char longname[254];
    for (unsigned i = 0; i < 253; i++)
        longname[i] = i % 2 ? '.' : 'a';
    longname[253] = 0;
    resolves(longname, 0, 1, 1);
    for (size_t i = 0; i <
         sizeof resolve_authority_partial_failures / sizeof resolve_authority_partial_failures[0];
         i++)
        resolves(resolve_authority_partial_failures[i].host, 0,
                 resolve_authority_partial_failures[i].type != 1,
                 resolve_authority_partial_failures[i].type != 28);
    resolves("v4.test", 0, 1, 0);
    resolves("v6.test", 0, 0, 1);
    resolves("chain.test", 0, 1, 1);
    resolves("many.test", 0, 4, 4);
    resolves("absent.test", ENOENT, 0, 0);
    resolves("nodata.test", ENOENT, 0, 0);
    resolves("truncated.test", EMSGSIZE, 0, 0);
    resolves("broken.test", EPROTO, 0, 0);
    resolves("broken-after-address.test", EPROTO, 0, 0);
    search_test();
    CHECK(resolve_start("bad..name", result, NULL) == -1 && errno == EINVAL);
    struct expected want = {0, 1, 1};
    unsigned before = completed;
    for (unsigned i = 0; i < 4; i++)
        CHECK(resolve_start("parallel.test", result, &want) == 0);
    CHECK(resolve_start("fifth.test", result, &want) < 0 && errno == EBUSY);
    waiting = 4;
    loop_drive_run(70000);
    CHECK_INT(completed, before + 4);
    write_file(config, "nameserver 127.0.0.2\nnameserver 127.0.0.1\n");
    CHECK(resolve_init(config, hostfile) == 0);
    uint64_t start = loop_now();
    resolves("retry.test", 0, 1, 1);
    CHECK(loop_now() - start >= 1900);
    write_file(config, "nameserver 127.0.0.2\n");
    CHECK(resolve_init(config, hostfile) == 0);
    /* A canceled query would time out first, against an expected success. */
    struct expected canceled = {0, 0, 0};
    CHECK(resolve_start("canceled.test", result, &canceled) == 0);
    resolve_cancel(&canceled);
    resolves("timeout.test", ETIMEDOUT, 0, 0);
    loop_del(&resolve_authority_dns);
    loop_del(&resolve_authority_silent);
    close(resolve_authority_dns.fd);
    close(resolve_authority_silent.fd);
    unlink(config);
    unlink(hostfile);
    char status[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t size = read(fd, status, sizeof status - 1);
    close(fd);
    CHECK(size > 0);
    status[size] = 0;
    char *hwm = strstr(status, "VmHWM:");
    CHECK(hwm);
    char *end = strchr(hwm, '\n');
    CHECK(end);
    CHECK(write(1, "unit_resolve: ", 14) == 14);
    CHECK(write(1, hwm, (size_t)(end - hwm + 1)) == end - hwm + 1);
    return 0;
}

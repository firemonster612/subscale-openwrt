/* Compare resolve1 calls against the pinned Go manager using a fake libsystemd. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sd_bus.h"
#include "dns/dns_os_resolved.h"
#include <dlfcn.h>
#include <errno.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    LINK = 12
};
struct sd_bus_message {
    const char *method;
    char wire[4096];
    size_t used;
};
static struct sd_bus_message message;
static int token, fd, library_missing, bus_missing;
static unsigned calls, domain_attempts;
static const char *expected_dns, *expected_domains;
static int default_route, reverting, reject_reverse, legacy_default;
static sd_bus_message_handler_t watch_owner, watch_installed;
static const struct dns_config *watch_config;
static const char *new_owner;

static void append(sd_bus_message *msg, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    size_t n = vfmt(msg->wire + msg->used, sizeof msg->wire - msg->used, format, args);
    va_end(args);
    CHECK(n < sizeof msg->wire - msg->used);
    msg->used += n;
}

static int open_system(sd_bus **bus)
{
    if (bus_missing)
        return -ENOENT;
    *bus = (void *)&token;
    return 0;
}

static sd_bus *unref(sd_bus *bus)
{
    CHECK(bus == (void *)&token);
    return NULL;
}

static int get_fd(sd_bus *bus)
{
    CHECK(bus == (void *)&token);
    return fd;
}

static int get_events(sd_bus *bus)
{
    CHECK(bus == (void *)&token);
    return EPOLLIN;
}

static int get_timeout(sd_bus *bus, uint64_t *timeout)
{
    CHECK(bus == (void *)&token);
    *timeout = UINT64_MAX;
    return 0;
}

static int process(sd_bus *bus, sd_bus_message **unused)
{
    CHECK(bus == (void *)&token && !unused);
    if (watch_installed) {
        sd_bus_message_handler_t installed = watch_installed;
        watch_installed = NULL;
        CHECK(!installed(&message, NULL, NULL));
        return 1;
    }
    eventfd_t n;
    if (eventfd_read(fd, &n))
        return 0;
    CHECK(n == 1 && !watch_owner(&message, NULL, NULL));
    return 1;
}

static int set_method_call_timeout(sd_bus *bus, uint64_t timeout)
{
    CHECK(bus == (void *)&token && timeout == 1000000);
    return 0;
}

static int add_match_async(sd_bus *bus, sd_bus_slot **slot, const char *match,
                           sd_bus_message_handler_t owner, sd_bus_message_handler_t installed,
                           void *ctx)
{
    CHECK(bus == (void *)&token && !slot && !ctx);
    CHECK_STR(match,
              "type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',"
              "interface='org.freedesktop.DBus',member='NameOwnerChanged',"
              "arg0='org.freedesktop.resolve1'");
    watch_owner = owner;
    watch_installed = installed;
    return 0;
}

static int message_new_method_call(sd_bus *bus, sd_bus_message **msg, const char *destination,
                                   const char *path, const char *interface, const char *method)
{
    CHECK(bus == (void *)&token);
    CHECK_STR(destination, "org.freedesktop.resolve1");
    CHECK_STR(path, "/org/freedesktop/resolve1");
    CHECK_STR(interface, "org.freedesktop.resolve1.Manager");
    message = (struct sd_bus_message){.method = method};
    *msg = &message;
    return 0;
}

static sd_bus_message *message_unref(sd_bus_message *msg)
{
    CHECK(msg == &message);
    return NULL;
}

static int message_open_container(sd_bus_message *msg, char type, const char *contents)
{
    append(msg, "[%c%s:", type, contents);
    return 0;
}

static int message_close_container(sd_bus_message *msg)
{
    append(msg, "]");
    return 0;
}

static int message_append(sd_bus_message *msg, const char *types, ...)
{
    va_list args;
    va_start(args, types);
    if (!strcmp(types, "(sb)")) {
        const char *name = va_arg(args, const char *);
        append(msg, "(%s,%d)", name, va_arg(args, int));
    } else {
        CHECK(types[0] == 'i');
        append(msg, "%d", va_arg(args, int));
        if (types[1] == 'b')
            append(msg, ",%d", va_arg(args, int));
        else if (types[1] == 's')
            append(msg, ",%s", va_arg(args, const char *));
        else
            CHECK(!types[1]);
    }
    va_end(args);
    return 0;
}

static int message_append_array(sd_bus_message *msg, char type, const void *p, size_t n)
{
    struct netaddr ip = {.family = n == 4 ? AF_INET : AF_INET6};
    CHECK(type == 'y' && (n == 4 || n == 16));
    memcpy(ip.ip, p, n);
    char text[NETADDR_TEXT_MAX];
    CHECK(!netaddr_format(&ip, text, sizeof text));
    append(msg, ",%s", text);
    return 0;
}

static int message_read(sd_bus_message *msg, const char *types, ...)
{
    CHECK(msg == &message);
    CHECK_STR(types, "sss");
    va_list args;
    va_start(args, types);
    *va_arg(args, const char **) = "org.freedesktop.resolve1";
    *va_arg(args, const char **) = ":1.10";
    *va_arg(args, const char **) = new_owner;
    va_end(args);
    return 1;
}

static const sd_bus_error *message_get_error(sd_bus_message *msg)
{
    CHECK(msg == &message);
    return NULL;
}

static int call(sd_bus *bus, sd_bus_message *msg, uint64_t timeout, sd_bus_error *error,
                sd_bus_message **reply)
{
    static const char *const methods[] = {
        "SetLinkDNS",          "SetLinkDomains", "SetLinkDefaultRoute", "SetLinkLLMNR",
        "SetLinkMulticastDNS", "SetLinkDNSSEC",  "SetLinkDNSOverTLS",   "FlushCaches",
    };
    CHECK(bus == (void *)&token && !reply && timeout > 0 && timeout <= 1000000);
    if (reverting) {
        CHECK(calls++ == 0);
        CHECK_STR(msg->method, "RevertLink");
        CHECK_STR(msg->wire, "12");
        return 0;
    }
    CHECK(calls < sizeof methods / sizeof *methods);
    CHECK_STR(msg->method, methods[calls]);
    if (calls == 1 && reject_reverse && domain_attempts++ == 0) {
        CHECK(strstr(msg->wire, ".arpa."));
        *error = (sd_bus_error){.message = "Argument list too long"};
        return -E2BIG;
    }
    switch (calls++) {
    case 0:
        CHECK_STR(msg->wire, expected_dns);
        break;
    case 1:
        CHECK_STR(msg->wire, expected_domains);
        break;
    case 2:
        CHECK_STR(msg->wire, default_route ? "12,1" : "12,0");
        if (legacy_default) {
            *error = (sd_bus_error){.name = "org.freedesktop.DBus.Error.UnknownMethod"};
            return -EBADR;
        }
        break;
    case 7:
        CHECK_STR(msg->wire, "");
        break;
    default:
        CHECK_STR(msg->wire, "12,no");
        break;
    }
    return 0;
}

static void error_free(sd_bus_error *error)
{
    *error = (sd_bus_error){0};
}

void *__wrap_dlopen(const char *file, int flags)
{
    CHECK_STR(file, "libsystemd.so.0");
    CHECK(flags == (RTLD_NOW | RTLD_LOCAL));
    return library_missing ? NULL : &token;
}
WRAP_STUB(dlopen);

#if _REDIR_TIME64
/* 32-bit musl redirects dlsym in dlfcn.h. Match the symbol called by sd_bus_load. */
void *__wrap_dlsym(void *lib, const char *symbol) __asm__("__wrap___dlsym_time64");
#endif
void *__wrap_dlsym(void *lib, const char *symbol)
{
    CHECK(lib == &token);
#define MOCK(name) \
    if (!strcmp(symbol, "sd_bus_" #name)) \
    return (void *)name
    MOCK(open_system);
    MOCK(unref);
    MOCK(get_fd);
    MOCK(get_events);
    MOCK(get_timeout);
    MOCK(process);
    MOCK(set_method_call_timeout);
    MOCK(add_match_async);
    MOCK(message_new_method_call);
    MOCK(message_unref);
    MOCK(message_open_container);
    MOCK(message_close_container);
    MOCK(message_append);
    MOCK(message_append_array);
    MOCK(message_read);
    MOCK(message_get_error);
    MOCK(call);
    MOCK(error_free);
#undef MOCK
    CHECK(!"unexpected sd-bus symbol");
    return NULL;
}
WRAP_STUB(dlsym);

unsigned __wrap_if_nametoindex(const char *name)
{
    CHECK_STR(name, "custom-tun");
    return LINK;
}
WRAP_STUB(if_nametoindex);

static struct dns_config config(const char *json)
{
    static struct netmap map;
    static uint8_t arena[32768], mem[16384];
    struct dns_config c;
    netmap_fixture(&map, arena, sizeof arena, json, strlen(json));
    CHECK(!dns_config_from_netmap(&c, &map, DNS_ACCEPT_ON, mem, sizeof mem));
    return c;
}

static void expect(const char *dns, const char *domains, int all)
{
    expected_dns = dns;
    expected_domains = domains;
    default_route = all;
    calls = domain_attempts = 0;
}

static const char service_dns[] = "12[a(iay):[riay:2,100.100.100.100][riay:10,fd7a:115c:a1e0::53]]";

static void test_magicdns(void)
{
    struct dns_config c = config(
        "{\"Node\":{\"ID\":1,\"Name\":\"node.example.ts.net.\",\"Addresses\":[\"100.64.1.2/32\"]},"
        "\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"example.ts.net\",\"example.ts.net.\"]}}");
    /* resolved.go writes search first and skips duplicate search/match entries.
     * manager.go supplies the tailnet's sorted reverse routes and both Quad100 IPs. */
    struct sd_bus_message domains = {0};
    append(&domains, "12[a(sb):(example.ts.net.,0)(0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.,1)");
    for (unsigned n = 100; n <= 127; n++)
        append(&domains, "(%u.100.in-addr.arpa.,1)", n);
    for (unsigned n = 64; n <= 99; n++)
        append(&domains, "(%u.100.in-addr.arpa.,1)", n);
    append(&domains, "]");
    expect(service_dns, domains.wire, 0);
    CHECK(!dns_resolved_set(&c, 0) && calls == 8);

    /* resolved.go retries SetLinkDomains without .arpa. and tolerates old resolved
     * omitting SetLinkDefaultRoute. The remaining methods still run in order. */
    reject_reverse = legacy_default = 1;
    expect(service_dns, "12[a(sb):(example.ts.net.,0)]", 0);
    CHECK(!dns_resolved_set(&c, 0) && calls == 8 && domain_attempts == 2);
    reject_reverse = legacy_default = 0;
}

static void test_exit_and_clear(void)
{
    struct dns_config c =
        config("{\"Node\":{\"ID\":1},\"DNSConfig\":{\"Domains\":[\"example.ts.net\"]}}");
    CHECK(!dns_config_set_resolver(&c, "http://100.64.0.8:1111/dns-query"));
    /* manager.go proxies the exit node's HTTP resolver. resolved.go adds a routing-only
     * root and enables the default route when Nameservers is set and MatchDomains is empty. */
    expect(service_dns, "12[a(sb):(example.ts.net.,0)(.,1)]", 1);
    CHECK(!dns_resolved_set(&c, 0) && calls == 8);

    /* The zero OSConfig still runs all eight resolved.go calls, with empty arrays and
     * a true default-route flag, since len(MatchDomains) == 0. */
    expect("12[a(iay):]", "12[a(sb):]", 1);
    CHECK(!dns_resolved_set(NULL, 0) && calls == 8);

    /* resolved.go's close path requests RevertLink with just the interface index. */
    reverting = 1;
    calls = 0;
    dns_resolved_close();
    CHECK(calls == 1);
    reverting = 0;
}

static void reapply(int restarted)
{
    if (restarted)
        CHECK(!dns_resolved_set(watch_config, 1));
}

static void test_split_and_restart(void)
{
    struct dns_config c =
        config("{\"DNSConfig\":{\"Routes\":{"
               "\"z.example\":[{\"Addr\":\"192.0.2.53\"},{\"Addr\":\"2001:db8::53\"}],"
               "\"a.example\":[{\"Addr\":\"192.0.2.53\"},{\"Addr\":\"2001:db8::53\"}]}}}");
    /* manager.go delegates a single shared resolver set to the OS. resolved.go
     * marks the two sorted matches routing-only, with no root or default route. */
    expect("12[a(iay):[riay:2,192.0.2.53][riay:10,2001:db8::53]]",
           "12[a(sb):(a.example.,1)(z.example.,1)]", 0);
    CHECK(!dns_resolved_set(&c, 0) && calls == 8);

    /* resolved.go ignores a lost owner and reapplies the complete last OSConfig
     * when a new owner appears. */
    CHECK(!loop_init());
    fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(fd >= 0);
    watch_config = &c;
    dns_resolved_watch(reapply);
    CHECK(!dns_resolved_waiting());
    calls = 0;
    new_owner = "";
    CHECK(!eventfd_write(fd, 1));
    loop_drive(2);
    CHECK(calls == 0);
    new_owner = ":1.11";
    CHECK(!eventfd_write(fd, 1));
    loop_drive(2);
    CHECK(calls == 8);
    dns_resolved_unwatch();
    close(fd);
    watch_config = NULL;
}

static void test_unavailable(void)
{
    /* Before any symbols have been loaded, fork to give dlopen failure its own
     * one-time loader state. resolved.go does not call resolve1 without a bus. */
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        library_missing = 1;
        CHECK(dns_resolved_set(NULL, 0) < 0 && errno == ENOTCONN && calls == 0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    bus_missing = 1;
    CHECK(dns_resolved_set(NULL, 0) < 0 && errno == ENOTCONN && calls == 0);
    bus_missing = 0;
}

int main(void)
{
    dns_resolved_interface("custom-tun");
    test_unavailable();
    test_magicdns();
    test_exit_and_clear();
    test_split_and_restart();
    return 0;
}

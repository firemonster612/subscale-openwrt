/* tailscale ip <peer>: a peer named by its name or one of its IPs, this node by its own name,
 * a Service by one of its addresses, and the reference's errors when nothing matches. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

static const char status[] =
    "{\"BackendState\":\"Running\",\"MagicDNSSuffix\":\"ts.net\","
    "\"TailscaleIPs\":[\"100.64.0.1\",\"fd7a:115c:a1e0::1\"],"
    "\"Self\":{\"DNSName\":\"self.ts.net.\",\"TailscaleIPs\":[\"100.64.0.1\",\"fd7a:115c:a1e0::1\"]"
    "},"
    "\"Peer\":{"
    "\"nodekey:a\":{\"DNSName\":\"peer1.ts.net.\","
    "\"TailscaleIPs\":[\"100.64.0.2\",\"fd7a:115c:a1e0::2\"]},"
    "\"nodekey:b\":{\"DNSName\":\"peer2.ts.net.\",\"TailscaleIPs\":[\"fd7a:115c:a1e0::3\"]}}}";

/* tailscale ip with flags and target; services answers the Services lookup, NULL when the
 * CLI must not make one. Its stdout and stderr into out, and its exit code. */
static int ip_of(const char *flag, const char *target, const char *services, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-ip");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "ip", (char *)flag, (char *)target};
    int argc = 5;
    if (!*flag) {
        argv[3] = argv[4];
        argc = 4;
    }
    cli_child_start(&cli, argc, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/status ", "200 OK", status);
    if (services)
        fake_localapi_reply(&api, "GET /localapi/v0/services ", "200 OK", services);
    int code = cli_child_finish(&cli, out, cap);
    fake_localapi_close(&api);
    return code;
}
static void check_ip(const char *flag, const char *target, const char *services, int code,
                     const char *want)
{
    char out[512];
    CHECK(ip_of(flag, target, services, out, sizeof out) == code);
    CHECK_STR(out, want);
}
int main(void)
{
    check_ip("", "peer1", NULL, 0, "100.64.0.2\nfd7a:115c:a1e0::2\n");
    check_ip("", "peer1.ts.net.", NULL, 0, "100.64.0.2\nfd7a:115c:a1e0::2\n");
    check_ip("-1", "PEER1", NULL, 0, "100.64.0.2\n");
    check_ip("-6", "100.64.0.2", NULL, 0, "fd7a:115c:a1e0::2\n");
    check_ip("-4", "fd7a:115c:a1e0::3", NULL, 1, "no Tailscale IPv4 address\n");
    check_ip("-4", "self", NULL, 0, "100.64.0.1\n");
    static const char web[] =
        "{\"svc:web\":{\"Name\":\"svc:web\",\"Addrs\":[\"100.100.0.9\",\"fd7a:115c:a1e0::9\"]}}";
    check_ip("", "fd7a:115c:a1e0::9", web, 0, "100.100.0.9\nfd7a:115c:a1e0::9\n");
    check_ip("", "100.64.0.10", web, 1, "no peer or service found with IP 100.64.0.10\n");
    return 0;
}

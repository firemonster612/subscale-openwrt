/* netcheck's report at its interface, for a check of four DERP regions: the text report
 * (the home region, then the latencies fastest first, a tie in region ID order and the
 * unanswered region last) and the one-line JSON report. The layout is
 * cmd/tailscale/cli/netcheck.go's. The fixture leaves IPv6 support unset. */
#include "../support/check.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_netcheck_report.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static const char now[] = "2026-11-22T10:20:30.123456789+01:00";
static const char derp_map[] =
    "{\"Node\":{},\"DERPMap\":{\"Regions\":{"
    "\"1\":{\"RegionID\":1,\"RegionCode\":\"nyc\",\"RegionName\":\"New York City\","
    "\"Nodes\":[{\"Name\":\"1a\",\"RegionID\":1,\"HostName\":\"derp1.example.com\"}]},"
    "\"2\":{\"RegionID\":2,\"RegionCode\":\"fra\",\"RegionName\":\"Frankfurt\","
    "\"Nodes\":[{\"Name\":\"2a\",\"RegionID\":2,\"HostName\":\"derp2.example.com\"}]},"
    "\"3\":{\"RegionID\":3,\"RegionCode\":\"sin\",\"RegionName\":\"Singapore\","
    "\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,\"HostName\":\"derp3.example.com\"}]},"
    "\"4\":{\"RegionID\":4,\"RegionCode\":\"lon\",\"RegionName\":\"London\","
    "\"Nodes\":[{\"Name\":\"4a\",\"RegionID\":4,\"HostName\":\"derp4.example.com\"}]}}}}";

static uint8_t memory[65536];
static struct netmap map;
static char json[16384], pretty[32768];

/* Prints rep's report of r in a child; its stdout into out. */
static void capture(const struct cli_netcheck_report *rep, const struct netcheck_result *r,
                    char *out, size_t cap)
{
    int fds[2];
    CHECK(!pipe(fds));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        close(fds[0]);
        CHECK(dup2(fds[1], STDOUT_FILENO) == STDOUT_FILENO);
        _exit(cli_netcheck_print(rep, r, now));
    }
    close(fds[1]);
    size_t used = 0;
    for (ssize_t n; (n = read(fds[0], out + used, cap - used - 1)) > 0;)
        used += (size_t)n;
    out[used] = 0;
    close(fds[0]);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
}

int main(void)
{
    static char out[8192];
    struct netaddr global = {.family = AF_INET, .port = 41641};
    CHECK(!netaddr_parse(&global, "203.0.113.5"));
    global.port = 41641;
    const struct netcheck_probe probes[] = {
        {.region = 1, .to = {.family = AF_INET}, .mapped = global, .latency_us = 12345, .sent = 1},
        {.region = 2, .to = {.family = AF_INET}, .mapped = global, .latency_us = 9000, .sent = 1},
        {.region = 3, .to = {.family = AF_INET}, .sent = 1},
        {.region = 4, .to = {.family = AF_INET}, .latency_us = 12345, .sent = 1}};
    const struct netcheck_result r = {
        .probes = probes, .nprobes = 4, .global = {global}, .varies = OPT_FALSE, .home = 2};
    netmap_init(&map, memory, sizeof memory);
    CHECK(!netmap_feed(&map, (const uint8_t *)derp_map, sizeof derp_map - 1));
    CHECK(netmap_end(&map) >= 0);
    struct cli_netcheck_report rep = {.map = &map,
                                      .format = CLI_NETCHECK_TEXT,
                                      .json = json,
                                      .json_cap = sizeof json,
                                      .pretty = pretty,
                                      .pretty_cap = sizeof pretty};
    char want[2048];
    capture(&rep, &r, out, sizeof out);
    fmt(want, sizeof want,
        "\nReport:\n\t* Time: 2026-11-22 10:20:30.123456789+01:00\n\t* UDP: true\n"
        "\t* IPv4: yes, 203.0.113.5:41641\n\t* IPv6: no, unavailable in OS\n"
        "\t* MappingVariesByDestIP: false\n\t* PortMapping: %s\n"
        "\t* Nearest DERP: Frankfurt\n\t* DERP latency:\n"
        "\t\t- fra: 9ms     (Frankfurt)\n\t\t- nyc: 12.3ms  (New York City)\n"
        "\t\t- lon: 12.3ms  (London)\n\t\t- sin:         (Singapore)\n",
        UTS_HAS_PORTMAPPER ? "not checked" : "binary built without portmapper support");
    CHECK_STR(out, want);

    rep.verbose = 1;
    capture(&rep, &r, out, sizeof out);
    CHECK(strstr(out, "\t\t- fra: 9ms     (derp2, Frankfurt)\n"));

    rep.format = CLI_NETCHECK_JSON_LINE;
    capture(&rep, &r, out, sizeof out);
    CHECK_STR(out,
              "{\"Now\":\"2026-11-22T10:20:30.123456789+01:00\",\"UDP\":true,"
              "\"IPv6\":false,\"IPv4\":true,\"IPv6CanSend\":false,\"IPv4CanSend\":true,"
              "\"OSHasIPv6\":false,\"ICMPv4\":false,\"MappingVariesByDestIP\":false,"
              "\"UPnP\":null,\"PMP\":null,\"PCP\":null,\"PreferredDERP\":2,"
              "\"RegionLatency\":{\"1\":12345000,\"2\":9000000,\"4\":12345000},"
              "\"RegionV4Latency\":{\"1\":12345000,\"2\":9000000,\"4\":12345000},"
              "\"RegionV6Latency\":{},\"GlobalV4Counters\":{\"203.0.113.5:41641\":2},"
              "\"GlobalV6Counters\":null,\"GlobalV4\":\"203.0.113.5:41641\","
              "\"GlobalV6\":\"\",\"CaptivePortal\":null}\n");
    return 0;
}

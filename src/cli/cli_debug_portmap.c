/* Forward portmap debug options through the CLI frame to the streaming diagnostic. */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_netip.h"
#include "cli/cli_out.h"
#include "proto/http1.h"
#include <stddef.h>
#include <stdint.h>

static const int64_t default_duration = INT64_C(5000000000);

static int print_body(void *ctx, const uint8_t *s, size_t n)
{
    (void)ctx;
    cli_out((const char *)s, n);
    return 0;
}

static int portmap_status(const struct lc_response *r, unsigned want)
{
    if (r->status == want || r->status == 403 || r->status == 412)
        return lc_check_status(r, want);
    return cli_fail("HTTP %u %s: %s", r->status, http1_reason(r->status), r->body);
}

static int parse_address(const char *flag, const char *value, char *out, size_t cap)
{
    struct netaddr ip;
    const char *zone;
    if (netaddr_parse_zone(&ip, value, &zone)) {
        char error[CLI_NETIP_ERROR_MAX];
        if (!cli_netip_parse_addr(value, error))
            return cli_fail("invalid --%s: %s", flag, error);
        return cli_fail("portmap option too long");
    }
    char addr[NETADDR_TEXT_MAX];
    netaddr_format(&ip, addr, sizeof addr);
    if (fmt(out, cap, zone ? "%s%%%s" : "%s", addr, zone) >= cap)
        return cli_fail("portmap option too long");
    return 0;
}

int cli_debug_portmap(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const char *gw = cli_flag_str("gateway-addr", ""), *self = cli_flag_str("self-addr", "");
    if (!!*gw != !!*self)
        return cli_fail(
            "if one of --gateway-addr and --self-addr is provided, the other must be as well");
    char gateway[128], local[128], addresses[256], encoded[768] = "";
    if (*gw) {
        if (parse_address("gateway-addr", gw, gateway, sizeof gateway) ||
            parse_address("self-addr", self, local, sizeof local))
            return 1;
        fmt(addresses, sizeof addresses, "%s/%s", gateway, local);
        if (url_escape(encoded, sizeof encoded, addresses))
            return cli_fail("portmap option too long");
    }
    int64_t ns = cli_flag_int("duration", default_duration);
    char duration[FMT_DURATION_MAX], duration_query[3 * FMT_DURATION_MAX], type[256], path[1300];
    fmt_duration(duration, sizeof duration, ns ? ns : default_duration);
    if (url_escape(duration_query, sizeof duration_query, duration) ||
        url_escape(type, sizeof type, cli_flag_str("type", "")))
        return cli_fail("portmap option too long");
    fmt(path, sizeof path, "/localapi/v0/debug-portmap?duration=%s%s%s&log_http=%s&type=%s",
        duration_query, *gw ? "&gateway_and_self=" : "", encoded,
        cli_flag_bool("log-http", 0) ? "true" : "false", type);
    const struct lc_request q = {.method = "GET", .path = path};
    struct lc_sink sink = {.body = print_body, .check_status = portmap_status};
    return lc_stream(&q, 200, &sink);
}

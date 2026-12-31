/* CLI entry points for the daemon's network probes and endpoint diagnostics. */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include <stdint.h>
#include <string.h>

int cli_debug_derp(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale debug derp <region>");
    char region[768], path[880];
    if (url_escape(region, sizeof region, argv[0]))
        return cli_fail("region name too long");
    fmt(path, sizeof path, "/localapi/v0/debug-derp-region?region=%s", region);
    struct lc_response r;
    if (lc_post(path, NULL, 0, 200, &r))
        return cli_fail("error %s: ", cli_error_text());
    if (cli_out_json(r.body, r.len, " ", ""))
        return 1;
    cli_out(LIT("\n"));
    return 0;
}

static const struct cli_status *running_status(void)
{
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st) {
        lc_fix_connect_error(1);
        return NULL;
    }
    return cli_running(st) ? st : NULL;
}

int cli_debug_peer_changes(int argc, char **argv)
{
    const struct cli_status *st = running_status();
    if (!st)
        return 1;
    if (argc != 1 || !*argv[0])
        return cli_fail("usage: tailscale debug peer-endpoint-changes <hostname-or-IP>");
    char ip[NETADDR_TEXT_MAX], path[128];
    int self = 0;
    if (cli_target_ip(st, argv[0], ip, &self))
        return 1;
    if (self) {
        fd_printf_stdout("%s is local Tailscale IP\n", ip);
        return 0;
    }
    if (strcmp(ip, argv[0]) != 0) {
        cli_log_time();
        fd_printf(2, "lookup \"%s\" => \"%s\"\n", argv[0], ip);
    }
    fmt(path, sizeof path, "/localapi/v0/debug-peer-endpoint-changes?ip=%s", ip);
    const struct lc_request q = {.method = "GET", .path = path};
    struct lc_response r;
    if (lc_send(&q, &r) != CLI_LC_OK)
        return 1;
    if (r.status == 404)
        return cli_fail("indenting returned JSON: invalid character 'p' after top-level value");
    if (r.status == 500 && r.len > 1 && !memcmp(r.body, LIT("no")))
        return cli_fail(
            "indenting returned JSON: invalid character 'o' in literal null (expecting 'u')");
    if (cli_out_json(r.body, r.len, "  ", ""))
        return cli_fail("indenting returned JSON: invalid JSON");
    if (!r.len || r.body[r.len - 1] != '\n')
        cli_out(LIT("\n"));
    return 0;
}

int cli_debug_dial_types(int argc, char **argv)
{
    const struct cli_status *st = running_status();
    if (!st)
        return 1;
    if (argc != 2 || !*argv[0] || !*argv[1])
        return cli_fail("usage: tailscale debug dial-types <hostname-or-IP> <port>");
    uint64_t port;
    const char *number = argv[1][0] == '+' ? argv[1] + 1 : argv[1];
    int invalid = parse_u64(number, strlen(number), 10, &port);
    if (invalid || port > 65535) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, argv[1]);
        return cli_fail("invalid port %s: strconv.ParseUint: parsing %s: %s", quoted, quoted,
                        !invalid ||
                                (strlen(number) && strspn(number, "0123456789") == strlen(number))
                            ? "value out of range"
                            : "invalid syntax");
    }
    char ip[NETADDR_TEXT_MAX], network[768], path[1000];
    int self = 0;
    if (cli_target_ip(st, argv[0], ip, &self))
        return 1;
    if (strcmp(ip, argv[0]) != 0) {
        cli_log_time();
        fd_printf(2, "lookup \"%s\" => \"%s\"\n", argv[0], ip);
    }
    if (url_escape(network, sizeof network, cli_flag_str("network", "tcp")))
        return cli_fail("network too long");
    fmt(path, sizeof path, "/localapi/v0/debug-dial-types?ip=%s&network=%s&port=%u", ip, network,
        (unsigned)port);
    const struct lc_request q = {.method = "POST", .path = path};
    struct lc_response r;
    if (lc_send(&q, &r) != CLI_LC_OK)
        return 1;
    cli_out(r.body, r.len);
    return 0;
}

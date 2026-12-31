/* Display the daemon's stored app connector routes, as in cmd/tailscale/cli/appcroutes.go.
 * Copyright Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/utf8.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_prefs.h"
#include "cli/cli_scratch.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

struct appc_domain_count {
    char name[DNSMSG_NAME_MAX + 1];
    size_t count, bytes;
};

static size_t addresses(struct cli_json_view list)
{
    size_t cursor = 0, count = 0;
    while (cli_json_item(list, &cursor).json)
        count++;
    return count;
}

static int domain_before(const struct appc_domain_count *a, const struct appc_domain_count *b)
{
    return a->count > b->count || (a->count == b->count && strcmp(a->name, b->name) < 0);
}

static size_t rune_count(const char *s, size_t n)
{
    const uint8_t *p = (const uint8_t *)s;
    size_t count = 0;
    while (n) {
        uint32_t cp;
        unsigned step = utf8_decode(p, n, &cp);
        n -= step ? step : 1;
        p += step ? step : 1;
        count++;
    }
    return count;
}

static void summarize(struct cli_json_view domains)
{
    struct appc_domain_count *list = cli_scratch_take(), entry = {0};
    size_t cursor = 0, count = 0, width = 0;
    while (count < CLI_SCRATCH_MAX / sizeof *list) {
        struct cli_json_view v = cli_json_next(domains, &cursor, entry.name, sizeof entry.name);
        if (!v.json)
            break;
        entry.count = addresses(v);
        entry.bytes = strlen(entry.name);
        if (entry.bytes > width)
            width = entry.bytes;
        size_t i = count;
        while (i && domain_before(&entry, &list[i - 1])) {
            list[i] = list[i - 1];
            i--;
        }
        list[i] = entry;
        count++;
    }
    for (size_t i = 0; i < count; i++)
        fd_printf_stdout("%s%*s %zu\n", list[i].name,
                         (int)(width - rune_count(list[i].name, list[i].bytes)), "", list[i].count);
    cli_scratch_give();
}

static struct cli_json_view or_null(struct cli_json_view v)
{
    return v.json ? v : (struct cli_json_view){LIT("null")};
}

static void print_all(struct cli_json_view domains, struct cli_json_view policy)
{
    cli_out(LIT("Learned Routes\n==============\n"));
    (void)cli_out_indented(domains.json, domains.len, " ");
    cli_out(LIT("\n\nRoutes from Policy\n==================\n"));
    (void)cli_out_indented(policy.json, policy.len, " ");
    cli_out(LIT("\n\n"));
}

int cli_appc_routes(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct ipn_prefs p;
    if (cli_pref_fetch(&p))
        return 1;
    if (!p.app_connector.advertise) {
        cli_out(LIT("not a connector\n"));
        return 0;
    }
    if (cli_flag_bool("n", 0)) {
        fd_printf_stdout("%zu\n", ipn_prefs_count(&p, IPF_ADVERTISE_ROUTES));
        return 0;
    }

    struct lc_response r;
    if (lc_get("/localapi/v0/appc-route-info", &r))
        return 1;
    struct cli_json_view info = lc_json(&r);
    struct cli_json_view domains = or_null(cli_json_get(info, "Domains"));
    if (cli_flag_bool("map", 0)) {
        cli_out(domains.json, domains.len);
        cli_out(LIT("\n"));
    } else if (cli_flag_bool("all", 0))
        print_all(domains, or_null(cli_json_get(info, "Control")));
    else
        summarize(domains);
    return 0;
}

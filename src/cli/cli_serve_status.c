/* Render serve status and funnel status trees.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_frame.h"
#include "cli/cli_json.h"
#include "cli/cli_netip.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_print.h"
#include "cli/cli_status.h"
#include "cli/cli_table.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

static int handler_row(void *ctx, size_t row, const char *cells[CLI_TABLE_COLUMNS])
{
    struct cli_serve_mounts *m = ctx;
    if (row >= m->count)
        return 0;
    fmt(m->label, sizeof m->label, "|-- %s", m->keys[row]);
    cells[0] = m->label;
    cells[1] = cli_serve_describe(serve_config_member(m->handlers, m->keys[row]), m->desc);
    cells[2] = m->desc;
    return 1;
}
static const char *funnel_state(struct serve_view v, const char *hostport)
{
    return serve_config_true(
               serve_config_member(serve_config_member(v, SERVE_FIELD_ALLOW_FUNNEL), hostport))
        ? "Funnel on"
        : "tailnet only";
}
/* Ends a status line, naming the service it belongs to. */
static void end_line(const char *service)
{
    if (*service)
        fd_printf_stdout(" (%s)", service);
    cli_out(LIT("\n"));
}
static int is_forward(struct serve_view tcp)
{
    char text[SERVE_STRING_MAX + 1];
    cli_json_text((struct cli_json_view){tcp.json, tcp.len}, SERVE_FIELD_TCP_FORWARD, text,
                  sizeof text);
    return text[0] != 0;
}
static int web_status(struct serve_view v, struct serve_view web, const char *hp,
                      const char *service)
{
    char address[SERVE_KEY_MAX], *host = NULL, *port;
    fmt_copy(address, sizeof address, hp);
    if (cli_netip_split_host_port(address, &host, &port))
        port = "";
    unsigned number;
    const char *err = cli_netip_parse_port(port, &number);
    if (err) {
        char quoted[4 * SERVE_KEY_MAX + 3];
        flag_quote(quoted, sizeof quoted, port);
        return cli_fail("strconv.ParseUint: parsing %s: %s", quoted, err);
    }
    if (!number)
        return cli_fail("port number must be non-zero");
    if (*web.json == 'n') {
        cli_out(LIT("\n"));
        return 0;
    }
    char canonical[sizeof "65535"];
    fmt(canonical, sizeof canonical, "%u", number);
    int http = cli_serve_is_http(v, canonical);
    const char *scheme = http ? "http" : "https";
    int standard = !strcmp(port, http ? "80" : "443");
    char at[CLI_SERVE_ORIGIN_MAX];
    const char *status = *service ? "tailnet only" : funnel_state(v, hp);
    if (!*service && http) {
        cli_serve_origin(at, host, strcspn(host, "."), port, standard);
        fd_printf_stdout("http://%s (%s)\n", at, status);
    }
    cli_serve_origin(at, host, strlen(host), port, standard);
    fd_printf_stdout("%s://%s (%s)", scheme, at, status);
    end_line(service);
    struct cli_serve_mounts mounts;
    cli_serve_sort_mounts(&mounts, serve_config_member(web, SERVE_FIELD_HANDLERS));
    struct cli_table table = {.columns = 3,
                              .aligned = 2,
                              .minwidth = 6,
                              .padding = 1,
                              .row = handler_row,
                              .ctx = &mounts};
    cli_table(&table);
    cli_out(LIT("\n"));
    return 0;
}
static int web_trees(struct serve_view v, const char *service)
{
    struct serve_view web = serve_config_member(v, SERVE_FIELD_WEB);
    const char *after = NULL, *raw;
    char key[SERVE_KEY_MAX];
    size_t len;
    while ((raw = json_value_next_key(web.json, web.len, after, key, sizeof key, &len))) {
        after = key;
        if (web_status(v, (struct serve_view){raw, len}, key, service))
            return 1;
    }
    return 0;
}

static int node_trees(struct serve_view v, const struct cli_status *st)
{
    struct serve_view tcp = serve_config_member(v, SERVE_FIELD_TCP), at;
    char key[SERVE_KEY_MAX], host[SERVE_KEY_MAX];
    cli_serve_host(host, st, "");
    size_t len;
    int any = 0;
    const char *after = NULL, *raw;
    while ((raw = json_value_next_key(tcp.json, tcp.len, after, key, sizeof key, &len))) {
        after = key;
        at = (struct serve_view){raw, len};
        if (!is_forward(at))
            continue;
        char hp[SERVE_KEY_MAX];
        fmt(hp, sizeof hp, "%s:%s", host, key);
        int tls = serve_config_member(at, SERVE_FIELD_TERMINATE_TLS).json != NULL;
        fd_printf_stdout("|-- tcp://%s (%s%s)", hp, tls ? "TLS-terminated TCP, " : "",
                         funnel_state(v, hp));
        cli_out(LIT("\n"));
        cli_serve_ip_lines(st, key);
        cli_serve_forward_line(at);
        any = 1;
    }
    if (any)
        cli_out(LIT("\n"));
    return web_trees(v, "");
}

static int service_trees(struct serve_view v, const struct cli_status *st, const char *service)
{
    if (serve_config_true(serve_config_member(v, SERVE_FIELD_TUN))) {
        fd_printf_stdout("tun (L3 forwarding) (%s)\n\n", service);
        return 0;
    }
    char host[SERVE_KEY_MAX];
    if (st->magic_dns_suffix[0])
        cli_serve_service_host(host, service, st->magic_dns_suffix);
    else
        fmt_copy(host, sizeof host, cli_service_label(service));
    struct serve_view tcp = serve_config_member(v, SERVE_FIELD_TCP);
    uint16_t ports[SERVE_TCP_MAX];
    size_t n = serve_config_ports(v, ports);
    for (size_t i = 0; i < n; i++) {
        char port[sizeof "65535"], target[SERVE_STRING_MAX + 1];
        fmt(port, sizeof port, "%u", ports[i]);
        struct serve_view at = serve_config_member(tcp, port);
        cli_json_text((struct cli_json_view){at.json, at.len}, SERVE_FIELD_TCP_FORWARD, target,
                      sizeof target);
        if (!*target)
            continue;
        int tls = serve_config_member(at, SERVE_FIELD_TERMINATE_TLS).json != NULL;
        fd_printf_stdout("tcp://%s:%s (%stailnet only) (%s)\n|--> tcp://%s\n\n", host, port,
                         tls ? "TLS-terminated TCP, " : "", service, target);
    }
    return web_trees(v, service);
}
static void funnel_header(struct serve_view v)
{
    if (!serve_config_funnel(v, NULL))
        return;
    cli_out(LIT("\n# Funnel on:\n"));
    size_t cursor = 0;
    char hp[SERVE_KEY_MAX];
    struct serve_view at, f = serve_config_member(v, SERVE_FIELD_ALLOW_FUNNEL);
    while ((at = serve_config_next(f, &cursor, hp)).json) {
        if (!serve_config_true(at))
            continue;
        char *port = strrchr(hp, ':');
        if (!port)
            continue;
        struct serve_view h =
            serve_config_member(serve_config_member(v, SERVE_FIELD_TCP), port + 1);
        int tcp = is_forward(h);
        if (!tcp && !strcmp(port, ":443"))
            *port = 0;
        fd_printf_stdout("#     - %s://%s\n", tcp ? "tcp" : "https", hp);
    }
    cli_out(LIT("\n"));
}
static void funnel_warning(struct serve_view v)
{
    size_t cursor = 0;
    char hp[SERVE_KEY_MAX];
    struct serve_view at, f = serve_config_member(v, SERVE_FIELD_ALLOW_FUNNEL);
    int warned = 0;
    while ((at = serve_config_next(f, &cursor, hp)).json) {
        const char *port = strrchr(hp, ':');
        if (serve_config_true(at) && port &&
            !serve_config_member(serve_config_member(v, SERVE_FIELD_TCP), port + 1).json) {
            fd_printf(2, "\nWarning: funnel=on for %s, but no serve config\n", hp);
            warned = 1;
        }
    }
    if (warned)
        fd_printf(2, "         run: `tailscale serve --help` to see how to configure handlers\n");
}
int cli_serve_status(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    static struct cli_serve s;
    if (cli_serve_load(&s))
        return 1;
    struct serve_view v = serve_config_view(&s.config);
    if (cli_flag_bool("json", 0)) {
        int rc = cli_out_json(v.json, v.len, "  ", "");
        cli_out(LIT("\n"));
        return rc ? 1 : 0;
    }
    funnel_header(v);
    if (!serve_config_nonempty(serve_config_member(v, SERVE_FIELD_TCP)) &&
        !serve_config_nonempty(serve_config_member(v, SERVE_FIELD_WEB)) &&
        !serve_config_nonempty(serve_config_member(v, SERVE_FIELD_SERVICES)) &&
        !serve_config_nonempty(serve_config_member(v, SERVE_FIELD_ALLOW_FUNNEL))) {
        cli_out(LIT("No serve config\n"));
        return 0;
    }
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    if (!st)
        return 1;
    if (node_trees(v, st))
        return 1;
    struct serve_view svcs = serve_config_member(v, SERVE_FIELD_SERVICES);
    size_t len;
    char key[SERVE_KEY_MAX];
    const char *after = NULL, *raw;
    while ((raw = json_value_next_key(svcs.json, svcs.len, after, key, sizeof key, &len))) {
        after = key;
        if (*raw != 'n' && service_trees((struct serve_view){raw, len}, st, key))
            return 1;
    }
    funnel_warning(v);
    return 0;
}

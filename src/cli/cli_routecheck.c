/* Render the LocalAPI reachability report as a table or a JSON prefix-to-routers map.
 * After Tailscale cmd/tailscale/cli/routecheck.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>

struct route_row {
    struct netprefix prefix;
    struct cli_json_view node;
};

static size_t route_rows(struct cli_json_view nodes, struct route_row *out)
{
    size_t cursor = 0, count = 0;
    struct cli_json_view node;
    while ((node = cli_json_item(nodes, &cursor)).json) {
        struct cli_json_view routes = cli_json_get(node, "routes"), route;
        size_t at = 0;
        while ((route = cli_json_item(routes, &at)).json) {
            char text[NETADDR_PREFIX_TEXT_MAX];
            struct netprefix p;
            if (json_value_string(route.json, route.len, text, sizeof text) >= 0 &&
                !prefix_parse(&p, text)) {
                if (out)
                    out[count] = (struct route_row){p, node};
                count++;
            }
        }
    }
    return count;
}

static int prefix_compare(const struct netprefix *a, const struct netprefix *b)
{
    if (a->family != b->family)
        return a->family == AF_INET ? -1 : 1;
    struct netprefix masked_a = prefix_masked(a), masked_b = prefix_masked(b);
    unsigned bytes = netaddr_ip_len(a->family);
    int c = memcmp(masked_a.ip, masked_b.ip, bytes);
    if (c)
        return c;
    if (a->bits != b->bits)
        return (int)a->bits - b->bits;
    return memcmp(a->ip, b->ip, bytes);
}

static int json_order(const void *left, const void *right)
{
    const struct route_row *a = left, *b = right;
    int c = prefix_compare(&a->prefix, &b->prefix);
    if (c)
        return c;
    /* The LocalAPI already sorts its nodes by ID. */
    return (a->node.json > b->node.json) - (a->node.json < b->node.json);
}

static int text_order(const void *left, const void *right)
{
    const struct route_row *a = left, *b = right;
    int c = prefix_compare(&a->prefix, &b->prefix);
    if (c)
        return c;
    char name_a[256], name_b[256];
    cli_json_text(a->node, "name", name_a, sizeof name_a);
    cli_json_text(b->node, "name", name_b, sizeof name_b);
    return strcmp(name_a, name_b);
}

static size_t shared_routes(struct route_row *rows, size_t count)
{
    size_t keep = 0;
    for (size_t i = 0, j; i < count; i = j) {
        j = i + 1;
        while (j < count && prefix_equal(&rows[i].prefix, &rows[j].prefix))
            j++;
        if (j > i + 1) {
            memmove(rows + keep, rows + i, (j - i) * sizeof *rows);
            keep += j - i;
        }
    }
    return keep;
}

static void print_json(const char *done, const struct route_row *rows, size_t count,
                       const char *indent)
{
    struct cli_json_output out;
    char buffer[4096];
    cli_json_output_start(&out, buffer, sizeof buffer, indent);
    struct json_w *w = &out.w;
    json_obj(w);
    json_key_str(w, "done", done);
    json_key(w, "routes");
    json_obj(w);
    for (size_t i = 0, j; i < count; i = j) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        prefix_format(&rows[i].prefix, text, sizeof text);
        json_key(w, text);
        json_arr(w);
        j = i;
        do {
            json_raw(w, rows[j].node.json, rows[j].node.len);
            j++;
        } while (j < count && prefix_equal(&rows[i].prefix, &rows[j].prefix));
        json_arr_end(w);
    }
    json_obj_end(w);
    json_obj_end(w);
    cli_json_output_close(&out);
    cli_out(LIT("\n")); /* The Go JSON encoder adds a newline before the command's own. */
}

static void print_text(char done[40], const struct route_row *rows, size_t count)
{
    struct gotime t;
    if (!gotime_parse(&t, done, strlen(done))) {
        fmt_time_local(done, 40, t.sec - GO_UNIX_OFFSET, 0);
        done[10] = ' ';
    }
    fd_printf_stdout("\nReachable routers at %s:\n\n", done);
    size_t prefix_width = 10, addr_width = 10;
    char prefix[NETADDR_PREFIX_TEXT_MAX], addr[NETADDR_TEXT_MAX], name[256];
    for (size_t i = 0; i < count; i++) {
        prefix_format(&rows[i].prefix, prefix, sizeof prefix);
        cli_json_text(rows[i].node, "addr", addr, sizeof addr);
        size_t p = strlen(prefix) + 5, a = strlen(addr) + 5;
        if (prefix_width < p)
            prefix_width = p;
        if (addr_width < a)
            addr_width = a;
    }
    fd_printf_stdout(" %-*s%-*sHOSTNAME\n", (int)prefix_width, "PREFIX", (int)addr_width, "IP");
    for (size_t i = 0; i < count; i++) {
        prefix_format(&rows[i].prefix, prefix, sizeof prefix);
        cli_json_text(rows[i].node, "addr", addr, sizeof addr);
        cli_json_text(rows[i].node, "name", name, sizeof name);
        size_t len = strlen(name);
        if (len && name[len - 1] == '.')
            name[len - 1] = 0;
        fd_printf_stdout(" %-*s%-*s%s\n", (int)prefix_width, prefix, (int)addr_width, addr, name);
    }
}

static int render(struct cli_json_view report)
{
    const char *format = cli_flag_format();
    bool json = *format != 0;
    bool pretty = !strcmp(format, "json");
    if (json && !pretty && strcmp(format, "json-line") != 0) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, format);
        return cli_fail("unknown output format %s", quoted);
    }
    if (!report.json || json_value_is_null(report.json, report.len))
        return cli_fail("routecheck: report unavailable");
    struct cli_json_view nodes = cli_json_get(report, "reachable");
    size_t count = route_rows(nodes, NULL);
    size_t bytes = count * sizeof(struct route_row);
    struct route_row *rows = NULL;
    if (count) {
        rows = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rows == MAP_FAILED)
            return cli_fail("routecheck: out of memory");
        route_rows(nodes, rows);
        qsort(rows, count, sizeof *rows, json ? json_order : text_order);
        count = shared_routes(rows, count);
    }
    char done[40];
    cli_json_text(report, "done", done, sizeof done);
    if (json)
        print_json(done, rows, count, pretty ? "\t" : NULL);
    else
        print_text(done, rows, count);
    if (rows)
        munmap(rows, bytes);
    return 0;
}

int cli_routecheck(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    const struct lc_request q = {.method = "POST",
                                 .path = cli_flag_bool("probe", 0)
                                     ? "/localapi/v0/routecheck?probe=true"
                                     : "/localapi/v0/routecheck"};
    struct lc_response response;
    if (lc_send(&q, &response) != CLI_LC_OK)
        return cli_fail("routecheck: error %s: ", cli_error_text());
    if (response.status == 204)
        return cli_fail("routecheck: report pending");
    if (lc_check_status(&response, 200))
        return cli_fail("routecheck: error %s: ", cli_error_text());
    return render(lc_json(&response));
}

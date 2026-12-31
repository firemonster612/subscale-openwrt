/* tailscale service list, after cmd/tailscale/cli/service.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "cli/cli_table.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

enum {
    SERVICE_COLUMNS = 5,
    SERVICE_CELL = 2048
};
struct service_row {
    char cell[SERVICE_COLUMNS][SERVICE_CELL];
};
static void append(char out[SERVICE_CELL], const char *s)
{
    size_t n = strlen(out);
    fmt(out + n, SERVICE_CELL - n, "%s%s", n ? ", " : "", s);
}
static const char *inferred_type(unsigned port)
{
    static const struct {
        unsigned port;
        const char *type;
    } ports[] = {{22, "ssh"},          {80, "http"},
                 {443, "http"},        {1433, "mssql"},
                 {3306, "mysql"},      {3389, "rdp"},
                 {5432, "postgresql"}, {5900, "vnc"},
                 {6443, "kubernetes"}, {9200, "elasticsearch"},
                 {26257, "cockroach"}, {27017, "mongodb"}};
    for (unsigned i = 0; i < sizeof ports / sizeof ports[0]; i++)
        if (ports[i].port == port)
            return ports[i].type;
    return NULL;
}
static void add_type(char types[16][128], unsigned *count, const char *type)
{
    for (unsigned i = 0; i < *count; i++)
        if (!strcmp(types[i], type))
            return;
    if (*count < 16)
        fmt_copy(types[(*count)++], sizeof types[0], type);
}
static void service_types(struct cli_json_view svc, char out[SERVICE_CELL])
{
    char types[16][128];
    unsigned count = 0;
    size_t cursor = 0;
    struct cli_json_view actions = cli_json_get(svc, "Actions"), v;
    int explicit = actions.json && actions.len > 2;
    struct cli_json_view list = explicit ? actions : cli_json_get(svc, "Ports");
    while ((v = cli_json_item(list, &cursor)).json) {
        char text[SERVICE_CELL];
        if (explicit) {
            cli_json_text(v, "Type", text, sizeof text);
            add_type(types, &count, text);
        } else if (!json_value_string(v.json, v.len, text, sizeof text)) {
            const char *number = !strncmp(text, LIT("tcp:")) ? text + 4 : text;
            uint64_t port;
            if (!parse_u64(number, strlen(number), 10, &port) && port <= 65535) {
                const char *type = inferred_type((unsigned)port);
                if (type)
                    add_type(types, &count, type);
            }
        }
    }
    out[0] = 0;
    for (unsigned i = 0; i < count && i < 2; i++)
        append(out, types[i]);
    if (count > 2) {
        char more[32];
        fmt(more, sizeof more, "%u %s", count - 2, count == 3 ? "other" : "others");
        append(out, more);
    }
}
static void make_row(struct service_row *row, struct cli_json_view svc, const char *suffix)
{
    memset(row, 0, sizeof *row);
    size_t cursor = 0;
    struct cli_json_view first = cli_json_item(cli_json_get(svc, "Addrs"), &cursor), v;
    if (first.json)
        json_value_string(first.json, first.len, row->cell[0], SERVICE_CELL);
    char name[SERVICE_CELL] = {0};
    cli_json_text(svc, "Name", name, sizeof name);
    const char *label = cli_service_label(name);
    if (label && *label && *suffix)
        fmt(row->cell[1], SERVICE_CELL, "%s.%s", label, suffix);
    cli_json_text(svc, "DisplayName", row->cell[2], SERVICE_CELL);
    struct cli_json_view ports = cli_json_get(svc, "Ports");
    cursor = 0;
    while ((v = cli_json_item(ports, &cursor)).json) {
        char port[128];
        if (!json_value_string(v.json, v.len, port, sizeof port))
            append(row->cell[3], port);
    }
    service_types(svc, row->cell[4]);
    static const char none[] = "-";
    for (unsigned i = 0; i < SERVICE_COLUMNS; i++)
        if (!row->cell[i][0])
            memcpy(row->cell[i], none, sizeof none);
}
/* The services to list and the row being printed; row 0 of the table is the header. */
struct service_rows {
    struct cli_json_view services;
    const char *suffix;
    size_t cursor;
    struct service_row row;
    char ip[SERVICE_CELL + 1];
};
static struct cli_json_view next_service(struct service_rows *t)
{
    struct cli_json_view svc = cli_json_item(t->services, &t->cursor);
    if (svc.json)
        make_row(&t->row, svc, t->suffix);
    return svc;
}
static int service_table_row(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS])
{
    static const char *const titles[] = {" IP", "HOSTNAME", "DISPLAY NAME", "ENDPOINTS", "TYPE"};
    struct service_rows *t = ctx;
    if (!r) {
        t->cursor = 0;
        memcpy(cells, titles, sizeof titles);
        return 1;
    }
    if (!next_service(t).json)
        return 0;
    fmt(t->ip, sizeof t->ip, " %s", t->row.cell[0]);
    cells[0] = t->ip;
    for (unsigned i = 1; i < SERVICE_COLUMNS; i++)
        cells[i] = t->row.cell[i];
    return 1;
}
static int print_services_json(struct service_rows *t, unsigned count)
{
    if (count)
        cli_out(LIT("[\n"));
    else
        cli_out(LIT("[]\n"));
    struct cli_json_view svc;
    for (unsigned index = 1; (svc = next_service(t)).json; index++) {
        char body[16384];
        struct json_w w;
        json_w_init(&w, body, sizeof body);
        json_obj(&w);
        size_t c = 0;
        char key[128];
        struct cli_json_view v;
        while ((v = cli_json_next(svc, &c, key, sizeof key)).json) {
            json_key(&w, key);
            json_raw(&w, v.json, v.len);
        }
        json_key_str(&w, "Hostname", !strcmp(t->row.cell[1], "-") ? "" : t->row.cell[1]);
        json_obj_end(&w);
        if (w.overflow)
            return cli_fail("service response too large");
        cli_out(LIT("  "));
        if (cli_out_indented(body, w.len, "  "))
            return cli_fail("service response too large");
        if (index < count)
            cli_out(LIT(",\n"));
        else
            cli_out(LIT("\n]\n"));
    }
    return 0;
}
static int print_services(struct cli_json_view services, const char *suffix, int as_json)
{
    static struct service_rows rows;
    rows.services = services;
    rows.suffix = suffix;
    rows.cursor = 0;
    size_t cursor = 0;
    unsigned count = 0;
    while (cli_json_item(services, &cursor).json)
        count++;
    if (as_json)
        return print_services_json(&rows, count);
    if (!count) {
        const char text[] = "No Tailscale Services are available to this node.\n";
        cli_out(text, sizeof text - 1);
        return 0;
    }
    /* text/tabwriter with minwidth 10 and padding 5, every cell tab-terminated. */
    struct cli_table table = {.columns = SERVICE_COLUMNS,
                              .aligned = SERVICE_COLUMNS,
                              .minwidth = 10,
                              .padding = 5,
                              .row = service_table_row,
                              .ctx = &rows};
    cli_out(LIT("\n"));
    cli_table(&table);
    return 0;
}
int cli_service(int argc, char **argv)
{
    (void)argv;
    int as_json = cli_flag_bool("json", 0);
    if (argc)
        return cli_fail("usage: tailscale service list");
    /* The reference gets the services first: their error wins when both fail. */
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    struct lc_response r;
    if (lc_get("/localapi/v0/services", &r))
        return 1;
    if (!st)
        return lc_fix_connect_error(1);
    return print_services(lc_json(&r), st->magic_dns_suffix, as_json);
}

/* Print effective Linux policy settings through the standard CLI frame.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_table.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>

struct policy_row {
    char cell[4][2048];
};

static void row(struct policy_row *r, const char *key, struct cli_json_view item)
{
    memset(r, 0, sizeof *r);
    fmt_copy(r->cell[0], sizeof r->cell[0], key);
    struct cli_json_view o = cli_json_get(item, "Origin");
    char name[128] = "", scope[256] = "";
    if (o.json) {
        cli_json_text(o, "Name", name, sizeof name);
        cli_json_text(o, "Scope", scope, sizeof scope);
        fmt(r->cell[1], sizeof r->cell[1], *name ? "%s (%s)" : "%s%s", *name ? name : scope,
            *name ? scope : "");
    }
    struct cli_json_view v = cli_json_get(item, "Value");
    if (!v.json)
        return;
    if (*v.json == '"') {
        json_value_string(v.json, v.len, r->cell[2], sizeof r->cell[2]);
    } else if (*v.json == '[') {
        size_t cursor = 0, used = 1;
        r->cell[2][0] = '[';
        struct cli_json_view part;
        while ((part = cli_json_item(v, &cursor)).json) {
            char text[512];
            if (json_value_string(part.json, part.len, text, sizeof text))
                break;
            size_t added =
                fmt(r->cell[2] + used, sizeof r->cell[2] - used, "%s%s", used > 1 ? " " : "", text);
            if (added >= sizeof r->cell[2] - used)
                break;
            used += added;
        }
        fmt(r->cell[2] + used, sizeof r->cell[2] - used, "]");
    } else
        fmt(r->cell[2], sizeof r->cell[2], "%.*s", (int)v.len, v.json);
}

/* Two header rows, then one row per setting; a setting's Error cell stays empty. */
struct policy_rows {
    struct cli_json_view settings;
    size_t cursor;
    struct policy_row row;
};
static int policy_table_row(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS])
{
    static const char *const headers[2][4] = {{"Name", "Origin", "Value", "Error"},
                                              {"----", "------", "-----", "-----"}};
    struct policy_rows *t = ctx;
    if (r < 2) {
        t->cursor = 0;
        memcpy(cells, headers[r], sizeof headers[r]);
        return 1;
    }
    char key[128];
    struct cli_json_view v = cli_json_next(t->settings, &t->cursor, key, sizeof key);
    if (!v.json)
        return 0;
    row(&t->row, key, v);
    for (unsigned i = 0; i < 4; i++)
        cells[i] = t->row.cell[i];
    return 1;
}

#define POLICY_PATH "/localapi/v0/policy/"
/* printPolicySettings: the effective policy, as JSON or a table. */
static int print_policy(const struct lc_response *response)
{
    if (cli_flag_bool("json", 0)) {
        if (cli_out_json(response->body, response->len, "\t", ""))
            return 1;
        cli_out(LIT("\n"));
        return 0;
    }
    struct cli_json_view settings = cli_json_present(lc_json(response), "Settings");
    if (!settings.json || settings.len <= 2) {
        cli_out(LIT("No policy settings\n"));
        return 0;
    }
    static struct policy_rows rows;
    rows.settings = settings;
    struct cli_table table = {
        .columns = 4, .aligned = 3, .padding = 2, .row = policy_table_row, .ctx = &rows};
    cli_table(&table);
    cli_out(LIT("\n"));
    return 0;
}
int cli_syspolicy_list(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response response;
    const struct lc_request q = {.method = "GET", .path = POLICY_PATH};
    return lc_expect(&q, 200, &response) || print_policy(&response);
}
int cli_syspolicy_reload(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response response;
    const struct lc_request q = {.method = "POST", .path = POLICY_PATH};
    return lc_expect(&q, 200, &response) || print_policy(&response);
}

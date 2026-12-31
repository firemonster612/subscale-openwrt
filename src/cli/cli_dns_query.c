/* Render DNS query answers directly from the wire message.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_dns.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_table.h"
#include "proto/json_write.h"
#include <string.h>

struct answer_rows {
    const struct cli_dns_result *result;
    size_t start, pos;
    unsigned count;
    struct cli_dns_answer answer;
    char ttl[16];
};

static int answer_row(void *ctx, size_t row, const char *cells[CLI_TABLE_COLUMNS])
{
    static const char *const head[2][CLI_TABLE_COLUMNS] = {
        {"Name", "TTL", "Class", "Type", "Body"}, {"----", "---", "-----", "----", "----"}};
    struct answer_rows *rows = ctx;
    if (row < 2) {
        rows->pos = rows->start;
        memcpy(cells, head[row], sizeof head[row]);
        return 1;
    }
    if (row - 2 >= rows->count || cli_dns_answer_read(rows->result, &rows->pos, &rows->answer))
        return 0;
    const struct cli_dns_answer *a = &rows->answer;
    fmt(rows->ttl, sizeof rows->ttl, "%u", a->ttl);
    cells[0] = a->name;
    cells[1] = rows->ttl;
    cells[2] = a->class;
    cells[3] = a->type;
    cells[4] = a->body;
    return 1;
}

static void query_text(const struct cli_dns_result *r, const char *code, struct answer_rows *rows)
{
    char quoted[CLI_ERROR_MAX];
    flag_quote(quoted, sizeof quoted, r->name);
    cli_out(LIT("DNS query for "));
    cli_out(quoted, strlen(quoted));
    fd_printf_stdout(" (%s) using internal resolver:\n\n", r->type);
    size_t cursor = 0;
    struct cli_json_view first = cli_json_item(r->resolvers, &cursor), p;
    if (first.json && !cli_json_item(r->resolvers, &cursor).json) {
        cli_out(LIT("Forwarding to resolver: "));
        cli_dns_resolver_text(first, CLI_DNS_QUERY);
        cli_out(LIT("\n"));
    } else {
        cli_out(LIT("Multiple resolvers available:\n"));
        cursor = 0;
        while ((p = cli_json_item(r->resolvers, &cursor)).json) {
            cli_out(LIT("  - "));
            cli_dns_resolver_text(p, CLI_DNS_QUERY);
            cli_out(LIT("\n"));
        }
    }
    fd_printf_stdout("\nResponse code: %s\n\n", code);
    if (!rows->start) {
        cli_out(LIT("No answers were returned.\n"));
        return;
    }
    if (!rows->count)
        cli_out(LIT("  (no answers found)\n"));
    struct cli_table table = {
        .columns = CLI_TABLE_COLUMNS, .aligned = 4, .padding = 2, .row = answer_row, .ctx = rows};
    cli_table(&table);
    cli_out(LIT("\n"));
}

static void query_json(const struct cli_dns_result *r, const char *code, struct answer_rows *rows)
{
    char buf[2048];
    struct cli_json_output out;
    cli_json_output_open(&out, buf, sizeof buf);
    struct json_w *w = &out.w;
    json_obj(w);
    json_key_str(w, "Name", r->name);
    json_key_str(w, "QueryType", r->type);
    if (r->resolvers.json && r->resolvers.len > 2 && *r->resolvers.json == '[') {
        json_key(w, "Resolvers");
        cli_dns_resolvers_json(w, r->resolvers);
    }
    json_key_str(w, "ResponseCode", code);
    if (rows->start) {
        json_key(w, "Answers");
        json_arr(w);
        size_t pos = rows->start;
        struct cli_dns_answer *a = &rows->answer;
        for (unsigned i = 0; i < rows->count && !cli_dns_answer_read(r, &pos, a); i++) {
            json_obj(w);
            json_key_str(w, "Name", a->name);
            json_key_u64(w, "TTL", a->ttl);
            json_key_str(w, "Class", a->class);
            json_key_str(w, "Type", a->type);
            json_key_str(w, "Body", a->body);
            json_obj_end(w);
        }
        json_arr_end(w);
    }
    json_obj_end(w);
    cli_json_output_close(&out);
}

int cli_dns_print_query(const struct cli_dns_result *r, enum cli_dns_format format)
{
    static const char *const codes[] = {
        [DNSMSG_RCODE_SUCCESS] = "RCodeSuccess",
        [DNSMSG_RCODE_FORMAT_ERROR] = "RCodeFormatError",
        [DNSMSG_RCODE_SERVER_FAILURE] = "RCodeServerFailure",
        [DNSMSG_RCODE_NAME_ERROR] = "RCodeNameError",
        [DNSMSG_RCODE_NOT_IMPLEMENTED] = "RCodeNotImplemented",
        [DNSMSG_RCODE_REFUSED] = "RCodeRefused",
    };
    if (r->len < DNSMSG_HEADER)
        return cli_fail("failed to parse DNS response: insufficient data for base length type");
    unsigned code = be16(r->wire + 2) & DNSMSG_FLAG_RCODE;
    char number[16];
    fmt(number, sizeof number, "%u", code);
    const char *text = code < sizeof codes / sizeof codes[0] ? codes[code] : number;
    struct answer_rows rows = {.result = r};
    if (code == DNSMSG_RCODE_SUCCESS) {
        if (dnsmsg_skip_questions(r->wire, r->len, &rows.start))
            return cli_fail("failed to parse DNS answers: insufficient data for base length type");
        rows.count = be16(r->wire + 6);
        size_t pos = rows.start;
        for (unsigned i = 0; i < rows.count; i++) {
            const char *err = cli_dns_answer_read(r, &pos, &rows.answer);
            if (err)
                return cli_fail("failed to parse DNS answers: %s", err);
        }
    }
    if (format == CLI_DNS_JSON)
        query_json(r, text, &rows);
    else
        query_text(r, text, &rows);
    return 0;
}

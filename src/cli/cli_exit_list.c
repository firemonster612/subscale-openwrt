/* Format exit-node lists by country and city, retaining selected nodes.
 * After Tailscale v1.104.7 exitnode.go. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "cli/cli_table.h"
#include <string.h>
#include <strings.h>

/* exitnode.go's peerStatus, for a peer without a recent handshake unless active. */
static void list_status(char *out, size_t cap, const struct cli_peer *ps)
{
    char seen[48];
    cli_last_seen(seen, sizeof seen, ps->last_seen);
    if (!ps->active && ps->exit_node)
        fmt(out, cap, "selected but offline%s", seen);
    else if (!ps->active && !ps->online)
        fmt(out, cap, "offline%s", seen);
    else
        fmt_copy(out, cap, ps->exit_node ? "selected" : "-");
}

enum {
    LIST_COLS = 5,
    LIST_CELL = 280
};
static const char *const list_header[LIST_COLS] = {" IP", "HOSTNAME", "COUNTRY", "CITY", "STATUS"};

/* One table row; ps NULL is the header. */
struct exit_row {
    const struct cli_peer *peer;
    const char *city;
};

static void list_row(char cells[LIST_COLS][LIST_CELL], const struct exit_row *row)
{
    if (!row) {
        for (unsigned c = 0; c < LIST_COLS; c++)
            fmt_copy(cells[c], LIST_CELL, list_header[c]);
        return;
    }
    const struct cli_peer *ps = row->peer;
    size_t len = strlen(ps->dns_name);
    char ip[NETADDR_TEXT_MAX] = "";
    if (ps->nips)
        (void)netaddr_format(&ps->ips[0], ip, sizeof ip);
    fmt(cells[0], LIST_CELL, " %s", ip);
    fmt(cells[1], LIST_CELL, "%.*s", (int)(len && ps->dns_name[len - 1] == '.' ? len - 1 : len),
        ps->dns_name);
    fmt_copy(cells[2], LIST_CELL, *ps->location.country ? ps->location.country : "-");
    fmt_copy(cells[3], LIST_CELL, *row->city ? row->city : "-");
    list_status(cells[4], LIST_CELL, ps);
}

struct list_rows {
    const struct exit_row *rows;
    size_t count;
    char cell[LIST_COLS][LIST_CELL];
};
static int list_table_row(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS])
{
    struct list_rows *t = ctx;
    if (r > t->count)
        return 0;
    list_row(t->cell, r ? &t->rows[r - 1] : NULL);
    for (unsigned c = 0; c < LIST_COLS; c++)
        cells[c] = t->cell[c];
    return 1;
}

/* text/tabwriter with minwidth 10 and padding 5 over the header and nodes:
 * every cell is tab-terminated, so every cell is padded. */
static void print_list(const struct exit_row *rows, size_t n)
{
    struct list_rows t = {.rows = rows, .count = n};
    struct cli_table table = {.columns = LIST_COLS,
                              .aligned = LIST_COLS,
                              .minwidth = 10,
                              .padding = 5,
                              .row = list_table_row,
                              .ctx = &t};
    cli_out(LIT("\n"));
    cli_table(&table);
}

static int peer_before(const struct cli_peer *a, const struct cli_peer *b)
{
    const struct exit_location *x = &a->location, *y = &b->location;
    int order = strcmp(x->country, y->country);
    if (!order)
        order = strcmp(x->country_code, y->country_code);
    if (!order && *x->country)
        order = strcmp(x->city, y->city);
    if (!order && *x->country)
        order = strcmp(x->city_code, y->city_code);
    if (!order && *x->country && x->priority != y->priority)
        return x->priority > y->priority;
    return order ? order < 0 : strcmp(a->dns_name, b->dns_name) < 0;
}

static size_t group_rows(struct exit_row *rows, const struct cli_peer *const *nodes, size_t count,
                         const char *filter)
{
    size_t nr = 0;
    for (size_t first = 0; first < count;) {
        size_t end = first + 1, cities = 0;
        const struct cli_peer *best = nodes[first];
        const char *country = best->location.country;
        const char *best_city_dns = NULL;
        while (end < count &&
               !strcmp(nodes[end]->location.country_code, best->location.country_code))
            end++;
        size_t any = nr++;
        for (size_t city = first; city < end;) {
            size_t next = city + 1;
            while (next < end &&
                   !strcmp(nodes[city]->location.city_code, nodes[next]->location.city_code))
                next++;
            cities++;
            const char *city_dns = nodes[city]->dns_name;
            for (size_t i = city + 1; i < next; i++)
                if (strcmp(nodes[i]->dns_name, city_dns) < 0)
                    city_dns = nodes[i]->dns_name;
            if (!best_city_dns || nodes[city]->location.priority > best->location.priority ||
                (nodes[city]->location.priority == best->location.priority &&
                 strcmp(city_dns, best_city_dns) < 0)) {
                best = nodes[city];
                best_city_dns = city_dns;
            }
            for (size_t i = city; i < next; i++) {
                const struct cli_peer *peer = nodes[i];
                if (!*country || *filter || i == city || peer->exit_node)
                    rows[nr++] = (struct exit_row){peer, peer->location.city};
            }
            city = next;
        }
        if (*country && cities > 1)
            rows[any] = (struct exit_row){best, "Any"};
        else {
            memmove(rows + any, rows + any + 1, (nr - any - 1) * sizeof *rows);
            nr--;
        }
        first = end;
    }
    return nr;
}

int cli_exit_node(int argc, char **argv)
{
    (void)argv;
    const char *filter = cli_flag_str("filter", "");
    if (argc)
        return cli_fail("unexpected non-flag arguments to 'tailscale exit-node list'");
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return lc_fix_connect_error(1);
    static const struct cli_peer *nodes[CLI_MAX_PEERS];
    static struct exit_row rows[2 * CLI_MAX_PEERS];
    size_t n = 0, offered = 0;
    int suggestions = 0;
    for (size_t p = 0; p < st->npeers; p++) {
        const struct cli_peer *ps = &st->peers[p];
        if (!ps->exit_node_option)
            continue;
        offered++;
        suggestions |= ps->suggest_exit;
        if (*filter && strcasecmp(ps->location.country, filter) != 0)
            continue;
        size_t k = n++;
        for (; k && peer_before(ps, nodes[k - 1]); k--)
            nodes[k] = nodes[k - 1];
        nodes[k] = ps;
    }
    if (!offered)
        return cli_fail("no exit nodes found");
    if (!n)
        return cli_fail("no exit nodes found for \"%s\"", filter);
    print_list(rows, group_rows(rows, nodes, n, filter));
    fd_printf_stdout(
        "\n# To view the complete list of exit nodes for a country, use `tailscale exit-node "
        "list --filter=` followed by the country name.\n# To use an exit node, use "
        "`tailscale set --exit-node=` followed by the IP or hostname.\n");
    if (suggestions)
        fd_printf_stdout(
            "# To have Tailscale suggest an exit node, use `tailscale exit-node suggest`.\n");
    return 0;
}

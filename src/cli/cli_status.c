/* tailscale status and tailscale ip, after cmd/tailscale/cli/status.go and ip.go. */
#define _GNU_SOURCE
#include "cli/cli_status.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_status_web.h"
#include "cli/cli_table.h"
#include "cli/cli_target.h"
#include "health/health_ids.h"
#include "ipn/ipn_state.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void owner(char *out, size_t cap, const struct cli_status *st, const struct cli_peer *p)
{
    int64_t uid = p->alt_sharer_user_id ? p->alt_sharer_user_id : p->user_id;
    if (!uid) {
        fmt(out, cap, "-");
        return;
    }
    for (size_t i = 0; i < st->nusers; i++) {
        if (st->users[i].id != uid)
            continue;
        const char *at = strchr(st->users[i].login, '@');
        fmt(out, cap, "%.*s",
            (int)(at ? at - st->users[i].login + 1 : (long)strlen(st->users[i].login)),
            st->users[i].login);
        return;
    }
    fmt(out, cap, "userid:%lld", (long long)uid); /* tailcfg.UserID.String */
}

static const char *active_exit_node_label(const struct cli_peer *p)
{
    if (p->exit_node)
        return "exit node; ";
    if (p->exit_node_option)
        return "offers exit node; ";
    return "";
}

static void activity(char *out, size_t cap, const struct cli_peer *p)
{
    char seen[48], offline[64] = "";
    size_t n = 0;
    int traffic = p->tx_bytes || p->rx_bytes;
    cli_last_seen(seen, sizeof seen, p->last_seen);
    if (!p->online)
        fmt(offline, sizeof offline, "; offline%s", seen);
    if (!p->active) {
        if (p->exit_node)
            n = fmt(out, cap, "idle; exit node%s", offline);
        else if (p->exit_node_option)
            n = fmt(out, cap, "idle; offers exit node%s", offline);
        else if (traffic)
            n = fmt(out, cap, "idle%s", offline);
        else if (!p->online)
            n = fmt(out, cap, "offline%s", seen);
        else
            n = fmt(out, cap, "-");
    } else {
        n = fmt(out, cap, "active; %s", active_exit_node_label(p));
        if (*p->relay && !*p->cur_addr && !*p->peer_relay)
            n += fmt(out + n, cap - n, "relay \"%s\"", p->relay);
        else if (*p->cur_addr)
            n += fmt(out + n, cap - n, "direct %s", p->cur_addr);
        else if (*p->peer_relay)
            n += fmt(out + n, cap - n, "peer-relay %s", p->peer_relay);
        if (!p->online)
            n += fmt_copy(out + n, cap - n, offline);
    }
    if (traffic && n < cap)
        fmt(out + n, cap - n, ", tx %lld rx %lld", (long long)p->tx_bytes, (long long)p->rx_bytes);
}

/* ipnstate.SortPeers: DNS name, host name, first IP, then key. */
static int peer_cmp(const struct cli_peer *a, const struct cli_peer *b)
{
    int v = strcmp(a->dns_name, b->dns_name);
    if (v)
        return v;
    v = strcmp(a->host_name, b->host_name);
    if (v)
        return v;
    v = a->nips && b->nips ? cli_netaddr_compare(&a->ips[0], &b->ips[0]) : 0;
    if (v)
        return v;
    return strcmp(a->key, b->key);
}

/* A location-based exit node, which exit-node list shows instead of status. */
static int is_location_exit(const struct cli_peer *p)
{
    static const char suffix[] = "mullvad.ts.net.";
    size_t len = strlen(p->dns_name);
    return p->exit_node_option && !p->exit_node && len >= sizeof suffix - 1 &&
        !strcmp(p->dns_name + len - (sizeof suffix - 1), suffix);
}

size_t cli_status_sorted_peers(const struct cli_status *st, uint16_t order[CLI_MAX_PEERS])
{
    size_t n = 0;
    for (size_t p = 0; p < st->npeers; p++) {
        const struct cli_peer *ps = &st->peers[p];
        if (ps->sharee_node)
            continue;
        size_t k = n++; /* insertion: order[0..n) stays sorted */
        while (k && peer_cmp(&st->peers[order[k - 1]], ps) > 0) {
            order[k] = order[k - 1];
            k--;
        }
        order[k] = (uint16_t)p;
    }
    return n;
}

/* The table's rows: with --header, two header rows, then the nodes. */
enum {
    CELL = 160
};
struct status_rows {
    const struct cli_status *st;
    size_t headers, count;
    const struct cli_peer *nodes[CLI_MAX_PEERS + 1];
    char cell[CLI_TABLE_COLUMNS][CELL];
};

static int status_row(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS])
{
    static const char *const head[2][CLI_TABLE_COLUMNS] = {
        {"IP", "Hostname", "Owner", "OS", "Status"}, {"--", "--------", "-----", "--", "------"}};
    struct status_rows *t = ctx;
    if (r < t->headers) {
        memcpy(cells, head[r], sizeof head[r]);
        return 1;
    }
    if (r - t->headers >= t->count)
        return 0;
    const struct cli_peer *p = t->nodes[r - t->headers];
    t->cell[0][0] = 0;
    if (p->nips)
        (void)netaddr_format(&p->ips[0], t->cell[0], CELL);
    cli_display_name(t->cell[1], CELL, t->st, p);
    owner(t->cell[2], CELL, t->st, p);
    fmt_copy(t->cell[3], CELL, p->os);
    activity(t->cell[4], CELL, p);
    for (unsigned c = 0; c < CLI_TABLE_COLUMNS; c++)
        cells[c] = t->cell[c];
    return 1;
}

static void print_health(const struct cli_status *st, unsigned first, unsigned count)
{
    fd_printf_stdout("# Health check:\n");
    for (unsigned i = first; i < first + count; i++) {
        cli_out(LIT("#     - "));
        cli_out(cli_status_health(st, i), st->health_offsets[i + 1] - st->health_offsets[i] - 1);
        cli_out(LIT("\n"));
    }
}

static int indent_status(void *ctx, const uint8_t *data, size_t n)
{
    /* Both daemons indent status with tabs. Hold back the final byte to drop the
     * encoder's trailing newline, which status --json does not print. */
    char *last = ctx;
    char out[2 * CLI_HTTP_READ_CHUNK];
    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        if (*last == '\t') {
            out[used++] = ' ';
            out[used++] = ' ';
        } else if (*last)
            out[used++] = *last;
        *last = (char)data[i];
    }
    cli_out(out, used);
    return 0;
}

static int print_status_json(enum cli_status_peers peers)
{
    char last = 0;
    const struct lc_request q = {.method = "GET", .path = cli_status_path(peers)};
    struct lc_sink sink = {.body = indent_status, .ctx = &last};
    int rc = lc_stream(&q, 200, &sink);
    if (!rc && last && last != '\n')
        cli_out(&last, 1);
    return rc;
}

int cli_status(int argc, char **argv)
{
    (void)argv;
    enum cli_status_peers peers =
        cli_flag_bool("peers", 1) ? CLI_STATUS_WITH_PEERS : CLI_STATUS_WITHOUT_PEERS;
    int active = cli_flag_bool("active", 0), self = cli_flag_bool("self", 1),
        header = cli_flag_bool("header", 0);
    if (argc)
        return cli_fail("unexpected non-flag arguments to 'tailscale status'");
    if (cli_flag_bool("json", 0))
        return lc_fix_connect_error(print_status_json(peers));
    const struct cli_status *st = cli_get_status(peers);
    if (!st)
        return lc_fix_connect_error(1);
    if (cli_flag_bool("web", 0))
        return cli_status_web();
    if (st->nhealth && st->state == IPN_NO_STATE) {
        print_health(st, 0, st->nhealth);
        fd_printf_stdout("\n");
    }
    if (!cli_running(st)) {
        if (st->state == IPN_NEEDS_LOGIN)
            for (unsigned i = 0; i < st->nhealth; i++)
                if (!strncmp(cli_status_health(st, i), HEALTH_MAP_LIMIT_PREFIX,
                             sizeof HEALTH_MAP_LIMIT_PREFIX - 1)) {
                    fd_printf_stdout("\n");
                    print_health(st, i, 1);
                    break;
                }
        return 1;
    }
    struct status_rows rows;
    rows.st = st;
    rows.headers = header ? 2 : 0;
    rows.count = 0;
    if (self)
        rows.nodes[rows.count++] = &st->self;
    int location_exits = 0;
    uint16_t order[CLI_MAX_PEERS];
    size_t n = peers == CLI_STATUS_WITH_PEERS ? cli_status_sorted_peers(st, order) : 0;
    for (size_t k = 0; k < n; k++) {
        const struct cli_peer *peer = &st->peers[order[k]];
        if (is_location_exit(peer))
            location_exits = 1;
        else if (!active || peer->active)
            rows.nodes[rows.count++] = peer;
    }
    /* Every cell is tab-terminated, so the last column is padded too. */
    struct cli_table table = {.columns = CLI_TABLE_COLUMNS,
                              .aligned = CLI_TABLE_COLUMNS,
                              .padding = 2,
                              .row = status_row,
                              .ctx = &rows};
    cli_table(&table);
    if (location_exits)
        fd_printf_stdout(
            "\n# To see the full list of exit nodes, including location-based exit nodes, "
            "run `tailscale exit-node list`  \n");
    if (st->nhealth) {
        fd_printf_stdout("\n");
        print_health(st, 0, st->nhealth);
    }
    return 0;
}

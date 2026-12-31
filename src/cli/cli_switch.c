/* cmd/tailscale/cli/switch.go. Copyright Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_prefs.h"
#include "cli/cli_profiles.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "cli/cli_table.h"
#include "ipn/ipn_state.h"
#include "proto/json_write.h"
#include <stdbool.h>
#include <string.h>
#include <time.h>

int cli_profiles_fetch(struct cli_profiles *all)
{
    struct lc_response r;
    if (lc_get("/localapi/v0/profiles/current", &r))
        return 1;
    cli_json_text(lc_json(&r), "ID", all->current, sizeof all->current);
    return lc_get("/localapi/v0/profiles/", &all->list);
}

int cli_profiles_next(const struct cli_profiles *all, size_t *cursor, struct cli_profile *v)
{
    struct cli_json_view p = cli_json_item(lc_json(&all->list), cursor);
    if (!p.json)
        return 0;
    cli_json_text(p, "ID", v->id, sizeof v->id);
    cli_json_text(p, "Name", v->name, sizeof v->name);
    struct cli_json_view network = cli_json_get(p, "NetworkProfile");
    cli_json_text(network, "DomainName", v->domain, sizeof v->domain);
    cli_json_text(network, "DisplayName", v->display, sizeof v->display);
    cli_json_text(cli_json_get(p, "UserProfile"), "LoginName", v->account, sizeof v->account);
    return 1;
}

const char *cli_profile_tailnet(const struct cli_profile *p)
{
    return *p->display ? p->display : p->domain;
}

/* The header, then each profile with the current one starred. */
struct profile_rows {
    const struct cli_profiles *all;
    size_t cursor;
    struct cli_profile profile;
    char account[sizeof((struct cli_profile *)0)->name + 1];
};
static int profile_row(void *ctx, size_t r, const char *cells[CLI_TABLE_COLUMNS])
{
    struct profile_rows *t = ctx;
    struct cli_profile *p = &t->profile;
    if (!r) {
        t->cursor = 0;
        cells[0] = "ID";
        cells[1] = "Tailnet";
        cells[2] = "Account";
        return 1;
    }
    if (!cli_profiles_next(t->all, &t->cursor, p))
        return 0;
    fmt(t->account, sizeof t->account, "%s%s", p->name, !strcmp(p->id, t->all->current) ? "*" : "");
    cells[0] = p->id;
    cells[1] = cli_profile_tailnet(p);
    cells[2] = t->account;
    return 1;
}

static int list_profiles(void)
{
    struct cli_profiles all;
    if (cli_profiles_fetch(&all))
        return 1;
    struct cli_profile profile, *p = &profile;
    size_t cursor = 0;
    if (cli_flag_bool("json", 0)) {
        struct json_w w;
        cli_json_body_take(&w);
        json_arr(&w);
        while (cli_profiles_next(&all, &cursor, p)) {
            json_obj(&w);
            json_key_str(&w, "id", p->id);
            json_key_str(&w, "nickname", p->name);
            json_key_str(&w, "tailnet", cli_profile_tailnet(p));
            json_key_str(&w, "account", p->account);
            json_key_bool(&w, "selected", !strcmp(p->id, all.current));
            json_obj_end(&w);
        }
        json_arr_end(&w);
        int printed = !cli_out_indented(w.buf, w.len, "");
        cli_json_body_give();
        if (!printed)
            return cli_fail("profile list too large");
        cli_out(LIT("\n"));
        return 0;
    }
    struct profile_rows rows = {.all = &all};
    struct cli_table table = {
        .columns = 3, .aligned = 2, .padding = 2, .row = profile_row, .ctx = &rows};
    cli_table(&table);
    return 0;
}

static int match_profile(const struct cli_profiles *all, const char *arg, struct cli_profile *p)
{
    for (unsigned field = 0; field < 4; field++) {
        size_t cursor = 0;
        while (cli_profiles_next(all, &cursor, p)) {
            const char *v[] = {p->id, p->domain, p->name, p->display};
            if (!strcmp(arg, v[field]))
                return 1;
        }
    }
    return 0;
}

static int profile_error(const char *action)
{
    return cli_fail("Failed to %s account: %s", action, cli_error_text());
}

/* Whether a state ends the wait; when it does, prints what it means and sets *code to the
 * command's exit code. */
static bool switch_settled(const struct cli_status *st, int *code)
{
    if (st->state == IPN_NO_STATE || st->state == IPN_STARTING)
        return false;
    *code = st->state != IPN_RUNNING && st->state != IPN_NEEDS_LOGIN;
    if (st->state == IPN_RUNNING)
        fd_printf_stdout("Success.\n");
    else if (st->state == IPN_NEEDS_LOGIN)
        fd_printf_stdout("Logged out.\nTo log in, run:\n  tailscale up\n");
    else if (st->state == IPN_STOPPED)
        fd_printf_stdout("Tailscale is stopped.\n");
    else if (st->state == IPN_NEEDS_MACHINE_AUTH)
        fd_printf_stdout("Machine is not yet approved by tailnet admin.\n");
    else
        fd_printf_stdout("unexpected state: %s\n", st->backend_state);
    return true;
}

static int wait_switch(void)
{
    for (;;) {
        const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
        if (!st) {
            fd_printf(2, "Error getting status: %s", cli_error_text());
            cli_clear_error();
            return 1;
        }
        int code;
        if (switch_settled(st, &code))
            return code;
        struct timespec delay = {.tv_nsec = 100000000};
        nanosleep(&delay, NULL);
    }
}

/* What switch and switch remove do to the profile they name. */
enum profile_change {
    PROFILE_SWITCH,
    PROFILE_REMOVE
};

static int change_profile(const char *arg, enum profile_change change)
{
    const char *action = change == PROFILE_SWITCH ? "switch to" : "remove";
    struct cli_profiles all;
    if (cli_profiles_fetch(&all))
        return profile_error(action);
    char quoted[1024];
    flag_quote(quoted, sizeof quoted, arg);
    struct cli_profile profile, *p = &profile;
    if (!match_profile(&all, arg, p))
        return cli_fail("No profile named %s", quoted);
    if (!strcmp(p->id, all.current)) {
        fd_printf_stdout("Already on account %s\n", quoted);
        return 0;
    }
    char path[256], id[192];
    if (url_escape(id, sizeof id, p->id))
        return cli_fail("invalid profile ID");
    fmt(path, sizeof path, "/localapi/v0/profiles/%s", id);
    const struct lc_request q = {.method = change == PROFILE_SWITCH ? "POST" : "DELETE",
                                 .path = path};
    struct lc_response r;
    if (lc_expect(&q, 204, &r))
        return change == PROFILE_SWITCH ? profile_error(action) : 1;
    if (change == PROFILE_REMOVE)
        return 0;
    fd_printf_stdout("Switching to account %s\n", quoted);
    return wait_switch();
}

int cli_switch(int argc, char **argv)
{
    if (cli_flag_bool("list", 0))
        return list_profiles();
    const char *error;
    if (cli_flag_bool("json", 0))
        error = "--json argument cannot be used with tailscale switch NAME";
    else if (argc != 1)
        error = "usage: tailscale switch NAME";
    else
        error = NULL;
    if (error) {
        fd_printf_stdout("%s\n", error);
        return 1;
    }
    return change_profile(argv[0], PROFILE_SWITCH);
}

int cli_switch_remove(int argc, char **argv)
{
    if (argc != 1) {
        fd_printf_stdout("usage: tailscale switch remove NAME\n");
        return 1;
    }
    return change_profile(argv[0], PROFILE_REMOVE);
}

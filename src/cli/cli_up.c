/* tailscale up, after cmd/tailscale/cli/up.go (runUp and prefsFromUpArgs). */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_up.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_exit.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_prefs.h"
#include "cli/cli_prefs_edit.h"
#include "cli/cli_qr.h"
#include "cli/cli_status.h"
#include "cli/cli_watch.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* What one IPN bus line tells runUp: State (-1 when absent), and ErrMessage, BrowseToURL and
 * SelfChange's key ("" when absent; an ErrMessage of "" still counts as given). */
struct notify_fields {
    int state;
    bool has_err;
    char err[512], url[512], self_key[80];
};
struct notify_parse {
    struct notify_fields *f;
    struct json_path path;
};
static int notify_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct notify_parse *p = ctx;
    const char *key = p->path.key[1];
    (void)truncated;
    json_path_token(&p->path, t, s, n);
    struct notify_fields *f = p->f;
    if (p->path.depth == 2 && t == JSON_STR && !strcmp(p->path.key[1], "SelfChange") &&
        !strcmp(p->path.key[2], "Key"))
        fmt(f->self_key, sizeof f->self_key, "%.*s", (int)n, s);
    if (p->path.depth != 1)
        return 0;
    if (t == JSON_STR && !strcmp(key, "ErrMessage")) {
        f->has_err = true;
        fmt(f->err, sizeof f->err, "%.*s", (int)n, s);
    } else if (t == JSON_STR && !strcmp(key, "BrowseToURL")) {
        fmt(f->url, sizeof f->url, "%.*s", (int)n, s);
    } else if (t == JSON_NUM && !strcmp(key, "State")) {
        int64_t v;
        if (!json_parse_i64(s, n, &v))
            f->state = (int)v;
    }
    return 0;
}

/* How runUp starts the backend once its watch is open: the whole start with new prefs, or
 * only WantRunning when the node is already logged in and no flag changes anything. */
enum up_start {
    UP_START_BACKEND,
    UP_START_RUNNING
};

/* Where up's watch of the IPN bus stands. */
enum up_progress {
    UP_WAITING,
    UP_RUNNING, /* done: the backend runs with the wanted node key */
    UP_FAILED   /* starting failed or the backend reported an error, recorded with cli_fail */
};
struct up_watch {
    const char *auth_key, *orig_auth_url, *orig_key, *control_url, *backend_state;
    bool force_reauth, json;
    enum up_progress progress;
    /* How to start once the bus is open, then how long to wait for Running (lc_now). */
    enum up_start start;
    const struct ipn_prefs *prefs;
    int64_t timeout, deadline;
    bool started, have_node_key;
    /* printed: up told the user to act, so it reports success; ipn_running: the last
     * State was Running; waiting_key: --force-reauth still waits for a SelfChange with
     * another node key. */
    bool printed, ipn_running, waiting_key;
    const char *qr_format;
    char last_url[512];
};

/* up --json's BrowseToURL object, which holds the URL's QR code unless they are omitted,
 * and the --qr flag's format, which a build without QR codes does not have. */
enum {
    UP_JSON_MAX = UTS_HAS_QRCODES ? 8192 : 1536,
    UP_JSON_INDENTED = UTS_HAS_QRCODES ? 8704 : 1600
};
static const char *qr_format(void)
{
    return UTS_HAS_QRCODES && cli_flag_bool("qr", 0) ? cli_flag_str("qr-format", "auto") : NULL;
}

/* printDeviceApprovalInfo, without --json. */
static void print_approval(struct up_watch *u)
{
    if (u->json) {
        fd_printf_stdout("{\n  \"BackendState\": \"NeedsMachineAuth\"\n}\n");
        return;
    }
    char url[300];
    fmt(url, sizeof url, "%s/admin/machines",
        !*u->control_url || cli_login_synonym(u->control_url) ? CLI_LOGIN_URL : u->control_url);
    if (!strcmp(url, u->last_url))
        return;
    fmt_copy(u->last_url, sizeof u->last_url, url);
    fd_printf(2, "\nTo approve your machine, visit (as admin):\n\n\t%s\n\n", url);
}

static void on_notify(void *ctx, const char *s, size_t n)
{
    struct up_watch *u = ctx;
    struct notify_fields f = {.state = -1};
    struct notify_parse p = {.f = &f};
    struct json_parser jp;
    char scratch[1024];
    json_init(&jp, scratch, sizeof scratch, notify_cb, &p);
    if (u->progress != UP_WAITING || json_feed(&jp, (const uint8_t *)s, n) != JSON_DONE)
        return;
    if (f.has_err) {
        cli_fail("backend error: %s", f.err);
        u->progress = UP_FAILED;
        return;
    }
    if (f.state == IPN_NEEDS_MACHINE_AUTH) {
        u->printed = true;
        print_approval(u);
    }
    if (f.state >= 0)
        u->ipn_running = f.state == IPN_RUNNING;
    if (*f.self_key && strcmp(f.self_key, u->orig_key) != 0)
        u->waiting_key = false;
    if (u->ipn_running && !u->waiting_key) {
        if (u->json)
            fd_printf_stdout("{\n  \"BackendState\": \"Running\"\n}\n");
        else if (u->printed)
            fd_printf(2, "Success.\n");
        u->progress = UP_RUNNING;
        return;
    }
    if (!*f.url || *u->auth_key || (u->force_reauth && !strcmp(f.url, u->orig_auth_url)) ||
        !strcmp(f.url, u->last_url))
        return;
    u->printed = true;
    fmt_copy(u->last_url, sizeof u->last_url, f.url);
    if (!u->json) {
        fd_printf(2, "\nTo authenticate, visit:\n\n\t%s\n\n", f.url);
        cli_qr_print(f.url, u->qr_format);
        return;
    }
    char body[UP_JSON_MAX], indented[UP_JSON_INDENTED];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    json_key_str(&w, "AuthURL", f.url);
    json_key_str(&w, "BackendState", u->backend_state);
    cli_qr_json(&w, f.url);
    json_obj_end(&w);
    size_t len = json_indent(indented, sizeof indented, body, w.len, "\t");
    if (len != (size_t)-1) {
        cli_out(indented, len);
        cli_out(LIT("\n"));
    }
}

/* healthmsg strings worth repeating after up. */
static void check_up_warnings(void)
{
    /* The health messages up repeats, by substring; any_case matches lowercased text. */
    static const struct {
        const char *text;
        uint8_t any_case;
    } worthy[] = {
        {"Tailscale SSH enabled, but ", 0},
        {IPN_WARN_ACCEPT_ROUTES_OFF, 0},
        {"this node is locked out; it will not have connectivity until it is signed.", 0},
        {"Tailnet Lock state is only being stored in-memory.", 0},
        {"update available: ", 1},
    };
    const char *warn[CLI_MAX_HEALTH];
    unsigned n = 0;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    if (!st)
        return;
    for (unsigned i = 0; i < st->nhealth; i++) {
        const char *warning = cli_status_health(st, i);
        char lower[512];
        fmt_copy(lower, sizeof lower, warning);
        ascii_lower_in_place(lower);
        for (unsigned w = 0; w < sizeof worthy / sizeof worthy[0]; w++)
            if (strstr(worthy[w].any_case ? lower : warning, worthy[w].text)) {
                warn[n++] = warning;
                break;
            }
    }
    if (n == 1)
        fd_printf_stdout("%s\n", warn[0]);
    if (n < 2)
        return;
    fd_printf_stdout("# Health check warnings:\n");
    for (unsigned i = 0; i < n; i++)
        fd_printf_stdout("#     - %s\n", warn[i]);
}

struct up_options {
    struct cli_pref_input prefs;
    const char *auth_key;
    bool force_reauth, reset, json;
    int flag_count;
    int64_t timeout;
    const char *qr_format, *command;
};

/* The options up and login share. */
static void read_up(struct up_options *o, const char *command)
{
    memset(o, 0, sizeof *o);
    cli_pref_read(&o->prefs, CLI_PREF_UP);
    o->auth_key = cli_flag_str("auth-key", "");
    o->qr_format = qr_format();
    o->flag_count = cli_flag_count();
    o->command = command;
}

/* runUp's interrupt: SIGINT or SIGTERM while up waits cancels its watch, and the reference
 * prints Go's context.Canceled as its error, exiting 1. */
static void cancel_up(int sig)
{
    (void)sig;
    ssize_t written = write(STDERR_FILENO, LIT("context canceled\n"));
    (void)written; /* nothing is left to report a failed write to */
    _exit(1);
}
/* Once the bus is open: starts the backend, then waits for Running or the --timeout. */
static int64_t up_next(void *ctx)
{
    struct up_watch *u = ctx;
    if (!u->started) {
        u->started = true;
        if (u->start == UP_START_RUNNING
                ? cli_prefs_edit_running()
                : cli_up_start(u->prefs, u->auth_key,
                               u->force_reauth || !u->have_node_key ? CLI_UP_LOGIN_INTERACTIVE
                                                                    : CLI_UP_NO_LOGIN)) {
            u->progress = UP_FAILED;
            return CLI_WATCH_STOP;
        }
        u->deadline = u->timeout > 0 ? lc_deadline(u->timeout) : 0;
    }
    if (u->progress != UP_WAITING || lc_expired(u->deadline))
        return CLI_WATCH_STOP;
    return u->deadline;
}

static int watch_up(const struct up_options *o, const struct ipn_prefs *p,
                    const struct cli_status *st, enum up_start start)
{
    struct up_watch u = {.auth_key = o->auth_key,
                         .orig_auth_url = st->auth_url,
                         .orig_key = st->self.key,
                         .control_url = p->control_url,
                         .force_reauth = o->force_reauth,
                         .waiting_key = o->force_reauth,
                         .json = o->json,
                         .backend_state = st->backend_state,
                         .start = start,
                         .prefs = p,
                         .timeout = o->timeout,
                         .have_node_key = st->have_node_key};
    u.qr_format = o->qr_format;
    const struct cli_watch watch = {.line = on_notify, .next = up_next, .ctx = &u};
    void (*previous_int)(int) = signal(SIGINT, cancel_up);
    void (*previous_term)(int) = signal(SIGTERM, cancel_up);
    enum lc_result watched = cli_watch(&watch);
    (void)signal(SIGINT, previous_int);
    (void)signal(SIGTERM, previous_term);
    if (watched == CLI_LC_FAILED || u.progress == UP_FAILED)
        return 1;
    if (u.progress != UP_RUNNING)
        return cli_fail("timeout waiting for Tailscale service to enter a Running state; check "
                        "health with \"tailscale status\"");
    return 0;
}

/* Whether the node has logged in to a control server and needs no new login. */
static int logged_in(const struct ipn_prefs *cur, const struct cli_status *st)
{
    return *cur->control_url && cur->persist.present && *cur->persist.user_profile.login_name &&
        st->state != IPN_NEEDS_LOGIN;
}
/* Whether --login-server names another control server, and not a synonym of the current. */
static int login_server_changed(const struct ipn_prefs *cur, const struct ipn_prefs *p)
{
    return strcmp(cur->control_url, p->control_url) != 0 &&
        !(cli_login_synonym(cur->control_url) && cli_login_synonym(p->control_url));
}

/* Brings the node up as status st finds it; the caller prints the health warnings that
 * follow a success. */
static int run_up(const struct up_options *o, const struct cli_status *st)
{
    struct ipn_prefs p, cur;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    fmt_copy(p.control_url, sizeof p.control_url, TS_DEFAULT_CONTROL_URL);
    p.want_running = 1;
    ipn_prefs_mask mask = {0};
    if (cli_pref_build(&p, mask, &o->prefs, st, CLI_PREF_UP) ||
        (*p.hostname && cli_dns_hostname_valid(p.hostname)))
        return 1;
    if (p.exit_node_allow_lan_access && !*p.exit_node_ip && !*p.auto_exit_node)
        return cli_fail("--exit-node-allow-lan-access can only be used with --exit-node");
    cli_warn_on_advertise_routes(&p);
    if (cli_pref_fetch(&cur))
        return 1;
    if (!o->prefs.text[CLI_PREF_NICKNAME])
        memcpy(p.profile_name, cur.profile_name, sizeof p.profile_name);
    /* A bare up on a logged-in node only sets WantRunning, whatever the other prefs are. */
    bool simple = !o->reset && !o->flag_count && logged_in(&cur, st);
    if (!o->reset && !simple && cli_up_reverts(&p, &cur, &o->prefs, st, o->command))
        return 1;
    bool running = st->state == IPN_RUNNING;
    bool changed_url = login_server_changed(&cur, &p);
    if (changed_url && running && !o->force_reauth)
        return cli_fail("can't change --login-server without --force-reauth");
    /* A running backend only takes the new prefs, unless up must log in again. */
    bool relogin = o->force_reauth || *o->auth_key || changed_url ||
        !ipn_prefs_same_text(&cur, &p, IPF_ADVERTISE_TAGS);
    if (running && !relogin) {
        mask[IPF_WANT_RUNNING] = 1;
        if (o->reset)
            for (unsigned i = 0; i < CLI_PREF_COUNT; i++)
                if (cli_pref_is_up(i))
                    cli_pref_mark(mask, i);
        return cli_prefs_edit(&p, mask);
    }
    return watch_up(o, simple ? &cur : &p, st, simple ? UP_START_RUNNING : UP_START_BACKEND);
}

static int up_from_status(const struct up_options *o)
{
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return lc_fix_connect_error(1);
    int code = run_up(o, st);
    if (!code)
        check_up_warnings();
    return code;
}

int cli_up(int argc, char **argv)
{
    struct up_options o;
    read_up(&o, "up");
    o.force_reauth = cli_flag_bool("force-reauth", 0);
    o.reset = cli_flag_bool("reset", 0);
    o.json = cli_flag_bool("json", 0);
    o.timeout = cli_flag_int("timeout", 0);
    return cli_reject_args(argc, argv) ? 1 : up_from_status(&o);
}

int cli_login(int argc, char **argv)
{
    const struct lc_request q = {.method = "PUT", .path = "/localapi/v0/profiles/"};
    struct lc_response r;
    if (lc_expect(&q, 201, &r))
        return 1;
    struct up_options o;
    read_up(&o, "login");
    o.prefs.text[CLI_PREF_NICKNAME] = cli_flag_str("nickname", NULL);
    return cli_reject_args(argc, argv) ? 1 : up_from_status(&o);
}

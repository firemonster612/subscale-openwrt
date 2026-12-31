/* Dispatch serve and funnel edits and own foreground IPN sessions.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/go_errno.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_services.h"
#include "cli/cli_status.h"
#include "cli/cli_target.h"
#include "cli/cli_watch.h"
#include "ipn/ipn_notify.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* runServe's interrupt in the foreground: the canceled watch ends the session, which the
 * daemon clears when the watch closes, and the reference returns nil. Exiting here also
 * covers a signal that lands between two waits, which a flag checked between them lost. */
static void interrupt_serve(int sig)
{
    (void)sig;
    _exit(0);
}
/* A foreground session: the config is applied once the bus names the session. */
struct serve_watch {
    struct cli_serve *s;
    const char *target;
    const struct json_w *caps;
    int rc, applied;
};
static void session_line(void *ctx, const char *text, size_t len)
{
    struct cli_serve *s = ((struct serve_watch *)ctx)->s;
    if (!s->session[0])
        cli_json_text((struct cli_json_view){text, len}, "SessionID", s->session,
                      sizeof s->session);
}
static int usage_error(enum cli_serve_product product)
{
    return cli_fail("try `tailscale %s --help` for usage info", cli_serve_product_name(product));
}
static int serve_error(const struct cli_serve *s)
{
    fd_printf(2, "error: %s\n\n", cli_error_text());
    return usage_error(s->product);
}
static int select_type(struct cli_serve *s)
{
    static const enum cli_serve_type types[] = {CLI_SERVE_HTTPS, CLI_SERVE_HTTP, CLI_SERVE_TCP,
                                                CLI_SERVE_TLS};
    unsigned count = 0;
    s->type = CLI_SERVE_HTTPS;
    fmt(s->port, sizeof s->port, "443");
    for (unsigned i = 0; i < sizeof types / sizeof types[0]; i++) {
        enum cli_serve_type type = types[i];
        if (s->product == CLI_PRODUCT_FUNNEL && type == CLI_SERVE_HTTP)
            continue;
        uint64_t port = cli_flag_uint(cli_serve_type_name(type), 0);
        if (!port)
            continue;
        if (port > 65535)
            return cli_fail("port number %llu is too high for https flag",
                            (unsigned long long)port);
        s->type = type;
        fmt(s->port, sizeof s->port, "%u", (unsigned)port);
        count++;
    }
    if (s->product == CLI_PRODUCT_SERVE && cli_flag_bool("tun", 0)) {
        s->type = CLI_SERVE_TUN;
        fmt(s->port, sizeof s->port, "0");
        count++;
    }
    return count > 1 ? cli_fail("cannot serve multiple types for a single mount point") : 0;
}
static int set_raw(struct cli_serve *s)
{
    char text[SERVE_JSON_MAX];
    size_t len = 0;
    for (;;) {
        ssize_t n = read(0, text + len, sizeof text - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return cli_fail("read /dev/stdin: %s", go_errno_text(errno));
        if (!n)
            break;
        len += (size_t)n;
        if (len == sizeof text)
            return cli_fail("serve config exceeds %u bytes", SERVE_JSON_MAX);
    }
    const char *err = serve_config_parse(&s->config, text, len);
    return err ? cli_fail("invalid JSON: %s", err) : cli_serve_save(s);
}
static int serve_setup(struct cli_serve *s)
{
    if (cli_serve_mount(s->mount, cli_flag_str("set-path", "")))
        return cli_fail("failed to clean the mount point: %s", cli_error_text());
    s->mount_set = *cli_flag_str("set-path", "") != 0;
    s->yes = cli_flag_bool("yes", 0);
    if (select_type(s))
        return serve_error(s);
    uint64_t proxy_protocol = cli_flag_uint("proxy-protocol", 0);
    s->proxy_protocol = (unsigned)proxy_protocol;
    if (cli_serve_is_web(s->type) && s->proxy_protocol)
        return cli_fail("PROXY protocol is only supported for TCP forwarding, not HTTP/HTTPS");
    if (proxy_protocol > 2)
        return cli_fail("invalid PROXY protocol version %llu; must be 1 or 2",
                        (unsigned long long)proxy_protocol);
    if (cli_serve_load(s))
        return cli_fail("error getting serve config: %s", cli_error_text());
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    if (!st)
        return cli_fail("getting client status: %s", cli_error_text());
    int running = cli_running(st);
    if (running)
        cli_serve_host(s->host, st, s->service);
    return !running;
}
static int serve_apply(struct cli_serve *s, const char *target, const struct json_w *caps)
{
    int rc = !s->off && cli_serve_remote(target);
    if (!rc && cli_serve_edit(s, target, caps))
        rc = serve_error(s);
    if (!rc)
        rc = cli_serve_save(s);
    if (!rc && !s->off)
        rc = cli_serve_message(s);
    return rc;
}
/* Waits for the session ID, applies the config, then serves until interrupted. */
static int64_t serve_next(void *ctx)
{
    struct serve_watch *w = ctx;
    if (!w->s->session[0])
        return 0;
    if (!w->applied) {
        w->applied = 1;
        w->rc = serve_apply(w->s, w->target, w->caps);
    }
    return w->rc ? CLI_WATCH_STOP : 0;
}
static int serve_session(struct cli_serve *s, const char *target, const struct json_w *caps)
{
    struct serve_watch w = {.s = s, .target = target, .caps = caps};
    const struct cli_watch watch = {
        .mask = IPN_NOTIFY_INITIAL_STATE, .line = session_line, .next = serve_next, .ctx = &w};
    if (s->bg || s->off)
        w.rc = serve_apply(s, target, caps);
    else if (cli_watch(&watch) == CLI_LC_FAILED &&
             (!w.applied || strcmp(cli_error_text(), "EOF") != 0))
        return 1; /* the daemon going away while serving ends the session quietly */
    if (!w.rc)
        cli_clear_error();
    return w.rc;
}
static int serve_run(int argc, char **argv, enum cli_serve_product product)
{
    static struct cli_serve s;
    memset(&s, 0, sizeof s);
    s.product = product;
    char cap_text[SERVE_JSON_MAX];
    struct json_w caps;
    json_w_init(&caps, cap_text, sizeof cap_text);
    if (product == CLI_PRODUCT_SERVE) {
        int rc = cli_serve_flags(&caps);
        if (rc)
            return rc;
    }
    if (argc == 1 && !strcmp(argv[0], "set-raw"))
        return set_raw(&s);
    if (cli_serve_legacy(argc, argv, product))
        return usage_error(product);
    int tun = product == CLI_PRODUCT_SERVE && cli_flag_bool("tun", 0);
    if (!argc && !tun)
        return cli_usage(0, NULL);
    if (argc > 2) {
        fd_printf(2, "Error: invalid number of arguments (%d)\n", argc);
        return usage_error(product);
    }
    s.off = argc > 0 && !strcmp(argv[argc - 1], "off");
    if ((tun && argc > 1) || (argc == 2 && !s.off)) {
        fd_printf(2, "Error: invalid argument format\n");
        return usage_error(product);
    }
    if (product == CLI_PRODUCT_SERVE) {
        fmt_copy(s.service, sizeof s.service, cli_flag_str("service", ""));
    }
    s.bg = cli_flag_bool("bg", s.service[0] != 0);
    if (product == CLI_PRODUCT_FUNNEL) {
        bool instructed;
        if (cli_serve_feature(CLI_PRODUCT_FUNNEL, &instructed))
            return 1;
        if (instructed)
            return 0;
    }
    if (s.service[0] && !s.bg)
        return cli_fail("Error: --service flag is only compatible with background mode");
    if (serve_setup(&s))
        return 1;
    if (!s.off && s.type == CLI_SERVE_HTTPS) {
        bool instructed;
        if (cli_serve_feature(CLI_PRODUCT_SERVE, &instructed))
            return cli_fail("error enabling https feature: %s", cli_error_text());
        if (instructed)
            return 0;
    }
    if (s.service[0] && !s.off) {
        struct lc_response r;
        if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r))
            return 1;
        struct cli_json_view self = cli_json_get(cli_json_object(r.body, r.len), "Self");
        struct cli_json_view tags = cli_json_get(self, "Tags");
        size_t cursor = 0;
        if (!cli_json_next(tags, &cursor, NULL, 0).json)
            return cli_fail("service hosts must be tagged nodes");
        cli_serve_approval(&s, self);
        if (cli_serve_services_pref(s.service, CLI_SERVICE_ADVERTISE))
            return 1;
    }
    if (!s.service[0] && s.type == CLI_SERVE_TUN)
        return cli_fail("tun mode is only supported for services");
    struct sigaction action = {.sa_handler = interrupt_serve}, previous;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, &previous);
    int rc = serve_session(&s, argc ? argv[0] : "", &caps);
    sigaction(SIGINT, &previous, NULL);
    return rc;
}
int cli_serve(int argc, char **argv)
{
    return serve_run(argc, argv, CLI_PRODUCT_SERVE);
}
int cli_funnel(int argc, char **argv)
{
    return serve_run(argc, argv, CLI_PRODUCT_FUNNEL);
}

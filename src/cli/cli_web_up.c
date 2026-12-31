/* Reconnect or reauthenticate via LocalAPI and the IPN notification stream.
 * After Tailscale v1.104.7 client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_prefs_edit.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "cli/cli_watch.h"
#include "cli/cli_web.h"
#include "crypto/crypto.h"
#include "ipn/ipn_state.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

struct web_up {
    char key[CLI_WEB_BODY_MAX], control_url[256], error[512], url[512];
    const struct cli_status *status;
    int64_t deadline;
    int reauth, done, started;
};

static void json_response(struct cli_web_request *r, unsigned status, const char *name,
                          const char *value)
{
    if (!name) {
        cli_web_reply(r, status, "application/json", LIT("{}"));
        return;
    }
    char body[4096];
    struct json_w w;
    json_w_init(&w, body, sizeof body - 1);
    json_obj(&w);
    json_key_str(&w, name, value);
    json_obj_end(&w);
    if (w.overflow) {
        cli_web_error(r, 500, "response too large");
        return;
    }
    body[w.len++] = '\n';
    const char *type = "application/json";
    if (status == 400)
        type = r->server->cgi ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
    cli_web_reply(r, status, type, body, w.len);
}

static int decode_option(struct web_up *up, struct cli_json_view value, const char *key)
{
    if (!value.json || *value.json == 'n')
        return 0;
    if (!strcmp(key, "ControlURL"))
        return json_value_string(value.json, value.len, up->control_url, sizeof up->control_url);
    if (!strcmp(key, "AuthKey"))
        return json_value_string(value.json, value.len, up->key, sizeof up->key);
    up->reauth = cli_json_true(value);
    return *value.json != 'f' && *value.json != 't';
}

static int decode_options(struct web_up *up, const char *data, size_t len)
{
    len = ascii_trim_space(&data, len);
    if (!len) {
        fmt_copy(up->error, sizeof up->error, "EOF");
        return -1;
    }
    if (!json_go_error_valid(data, len, up->error, sizeof up->error))
        return -1;
    if (*data == 'n')
        return 0;
    if (*data != '{') {
        fmt(up->error, sizeof up->error,
            "json: cannot unmarshal %s into Go value of type web.tailscaleUpOptions",
            json_value_kind(data));
        return -1;
    }
    static const char *const keys[] = {"Reauthenticate", "ControlURL", "AuthKey"};
    const struct cli_json_view options = {data, len};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        const struct cli_json_view value = cli_json_get(options, keys[i]);
        if (decode_option(up, value, keys[i])) {
            fmt(up->error, sizeof up->error,
                "json: cannot unmarshal %s into Go struct field tailscaleUpOptions.%s of type %s",
                json_value_kind(value.json), keys[i], i ? "string" : "bool");
            return -1;
        }
    }
    return 0;
}

static int edit_control_url(const struct web_up *up)
{
    char body[2048];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    json_key_bool(&w, "ControlURLSet", 1);
    json_key_str(&w, "ControlURL", up->control_url);
    json_obj_end(&w);
    const struct lc_request q = {
        .method = "PATCH",
        .path = "/localapi/v0/prefs",
        .body = w.buf,
        .length = (int64_t)w.len,
        .deadline = up->deadline,
    };
    struct lc_response r;
    return w.overflow || lc_expect(&q, 200, &r);
}

static int start_backend(const struct web_up *up)
{
    struct json_w w;
    cli_json_body_take(&w);
    json_obj(&w);
    json_key_str(&w, "FrontendLogID", "");
    json_key(&w, "UpdatePrefs");
    json_null(&w);
    json_key_str(&w, "AuthKey", up->key);
    json_obj_end(&w);
    const struct lc_request q = {
        .method = "POST",
        .path = "/localapi/v0/start",
        .body = w.buf,
        .length = (int64_t)w.len,
        .deadline = up->deadline,
    };
    struct lc_response r;
    int result = w.overflow || lc_expect(&q, 204, &r);
    crypto_wipe(w.buf, w.len);
    cli_json_body_give();
    return result;
}

static int64_t next_up(void *ctx)
{
    struct web_up *up = ctx;
    if (!up->started) {
        up->started = 1;
        if (up->status->state != IPN_RUNNING) {
            if (*up->control_url && edit_control_url(up))
                cli_web_log("edit prefs: LocalAPI request failed");
            if (start_backend(up))
                cli_web_log("start: LocalAPI request failed");
        }
        const struct lc_request q = {
            .method = "POST",
            .path = "/localapi/v0/login-interactive",
            .deadline = up->deadline,
        };
        struct lc_response r;
        if (up->reauth && lc_expect(&q, 204, &r))
            cli_web_log("startLogin: LocalAPI request failed");
        cli_clear_error();
    }
    return up->done ? CLI_WATCH_STOP : 0;
}

static void on_notify(void *ctx, const char *s, size_t len)
{
    struct web_up *up = ctx;
    if (up->done)
        return;
    struct cli_json_view msg = {s, len};
    if (cli_json_u64(msg, "State") == IPN_RUNNING) {
        up->done = 1;
        return;
    }
    char error[sizeof up->error - sizeof "backend error: "];
    cli_json_text(msg, "ErrMessage", error, sizeof error);
    if (*error) {
        fmt(up->error, sizeof up->error, "backend error: %s", error);
        up->done = 1;
        return;
    }
    cli_json_text(msg, "BrowseToURL", up->url, sizeof up->url);
    if (*up->url && strcmp(up->url, up->status->auth_url) != 0)
        up->done = 1;
    else
        up->url[0] = 0;
}

static void run_up(struct web_up *up)
{
    if (!up->reauth) {
        if (*up->status->auth_url) {
            fmt_copy(up->url, sizeof up->url, up->status->auth_url);
            return;
        }
        if (up->status->state == IPN_RUNNING)
            return;
        if (up->status->state == IPN_STOPPED) {
            if (cli_prefs_edit_running())
                fmt_copy(up->error, sizeof up->error, cli_error_text());
            return;
        }
    }
    up->deadline = lc_deadline(CLI_WEB_TIMEOUT_SECONDS * INT64_C(1000000000));
    const struct cli_watch watch = {
        .line = on_notify,
        .next = next_up,
        .ctx = up,
        .skip_oversized = 1,
        .deadline = up->deadline,
    };
    enum lc_result result = cli_watch(&watch);
    if (result == CLI_LC_DEADLINE)
        fmt_copy(up->error, sizeof up->error, "context deadline exceeded");
    else if (result == CLI_LC_FAILED)
        fmt_copy(up->error, sizeof up->error, cli_error_text());
}

void cli_web_up(struct cli_web_request *r)
{
    struct web_up up = {.status = cli_get_status(CLI_STATUS_WITH_PEERS)};
    if (!up.status) {
        cli_web_error(r, 500, cli_error_text());
        return;
    }
    if (decode_options(&up, r->body, r->body_len)) {
        json_response(r, 400, "error", up.error);
    } else {
        run_up(&up);
        if (*up.error)
            json_response(r, 500, "error", up.error);
        else if (*up.url)
            json_response(r, 200, "url", up.url);
        else
            json_response(r, 200, NULL, NULL);
    }
    crypto_wipe(up.key, sizeof up.key);
}

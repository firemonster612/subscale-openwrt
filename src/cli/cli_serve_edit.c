/* Apply one serve command to a bounded ServeConfig JSON document.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_internal.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

static struct serve_view member(const struct serve_config *c, const char *map, const char *key)
{
    return serve_config_member(serve_config_member(serve_config_view(c), map), key);
}
static int replace(struct serve_config *c, const char *map, const char *key, const char *value)
{
    const char *path[] = {map, key, NULL};
    return cli_serve_replace(c, path, value);
}
static int web_handler(struct cli_serve *s, const char *target, const struct json_w *caps,
                       char out[SERVE_JSON_MAX], size_t *len)
{
    struct json_w w;
    json_w_init(&w, out, SERVE_JSON_MAX - 1);
    json_obj(&w);
    if (!strncmp(target, LIT("text:"))) {
        if (!target[5])
            return cli_fail("unable to serve; text cannot be an empty string");
        json_key_str(&w, SERVE_FIELD_TEXT, target + 5);
    } else if (*target == '/') {
        char path[SERVE_STRING_MAX + 1];
        if (fmt_copy(path, sizeof path, target) >= sizeof path)
            return cli_fail("invalid path");
        path_clean(path);
        struct stat st;
        if (stat(path, &st))
            return cli_fail("invalid path");
        if (S_ISDIR(st.st_mode) && s->mount[strlen(s->mount) - 1] != '/') {
            size_t n = strlen(s->mount);
            if (n + 1 >= sizeof s->mount)
                return cli_fail("invalid mount point");
            s->mount[n] = '/';
            s->mount[n + 1] = 0;
        }
        json_key_str(&w, SERVE_FIELD_PATH, path);
    } else {
        char proxy[SERVE_STRING_MAX + 1];
        if (cli_serve_target(proxy, target, s->type))
            return 1;
        json_key_str(&w, SERVE_FIELD_PROXY, proxy);
        if (caps && caps->len) {
            if (caps->overflow)
                return cli_fail("handler exceeds serve config limit");
            json_key(&w, SERVE_FIELD_ACCEPT_APP_CAPS);
            json_raw(&w, caps->buf, caps->len);
        }
    }
    json_obj_end(&w);
    if (w.overflow)
        return cli_fail("handler exceeds serve config limit");
    *len = w.len;
    return 0;
}
static int set_web(struct cli_serve *s, struct serve_config *c, const char *hp, const char *target,
                   const struct json_w *caps)
{
    char handler[SERVE_JSON_MAX];
    size_t len = 0;
    if (web_handler(s, target, caps, handler, &len))
        return cli_fail("failed apply web serve: %s", cli_error_text());
    if (serve_config_nonempty(
            serve_config_member(member(c, SERVE_FIELD_TCP, s->port), SERVE_FIELD_TCP_FORWARD)) ||
        serve_config_member(member(c, SERVE_FIELD_TCP, s->port), SERVE_FIELD_TCP_FORWARD).json)
        return cli_fail("failed apply web serve: cannot serve web; already serving TCP");
    handler[len] = 0;
    const char *path[] = {SERVE_FIELD_WEB, hp, SERVE_FIELD_HANDLERS, s->mount, NULL};
    if (cli_serve_replace(c, path, handler))
        return 1;
    char alternate[SERVE_KEY_MAX];
    size_t n = strlen(s->mount);
    fmt(alternate, sizeof alternate, "%s%s", s->mount, n && s->mount[n - 1] == '/' ? "" : "/");
    if (n > 1 && s->mount[n - 1] == '/')
        alternate[n - 1] = 0;
    if (strcmp(alternate, s->mount) != 0) {
        path[3] = alternate;
        if (cli_serve_replace(c, path, NULL))
            return 1;
    }
    return replace(c, SERVE_FIELD_TCP, s->port,
                   s->type == CLI_SERVE_HTTP ? "{\"HTTP\":true}" : "{\"HTTPS\":true}");
}
static int set_tcp(const struct cli_serve *s, struct serve_config *c, const char *target)
{
    if (s->mount_set)
        return cli_fail("cannot mount a path for TCP serve");
    char expanded[SERVE_STRING_MAX + 1];
    if (cli_serve_target(expanded, target, s->type))
        return cli_fail("failed to apply TCP serve: unable to expand target: %s", cli_error_text());
    int unix_socket = !strncmp(expanded, LIT("unix:"));
    if (unix_socket && s->proxy_protocol)
        return cli_fail(
            "failed to apply TCP serve: PROXY protocol is not supported with unix socket targets");
    char *forward = unix_socket ? expanded : expanded + 6;
    if (!unix_socket) {
        char *end = strpbrk(forward, "/?#");
        if (end)
            *end = 0;
        const char *port = strrchr(forward, ':');
        if (!port || !port[1])
            return cli_fail("failed to apply TCP serve: TCP target \"%s\" must include a port",
                            target);
    }
    struct serve_view tcp = member(c, SERVE_FIELD_TCP, s->port);
    if (serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTP)) ||
        serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTPS)))
        return cli_fail(
            "failed to apply TCP serve: cannot serve TCP; already serving web on %s for %s",
            s->port, s->service[0] ? s->service : s->host);
    char handler[1400];
    struct json_w w;
    json_w_init(&w, handler, sizeof handler - 1);
    json_obj(&w);
    json_key_str(&w, SERVE_FIELD_TCP_FORWARD, forward);
    if (s->type == CLI_SERVE_TLS)
        json_key_str(&w, SERVE_FIELD_TERMINATE_TLS, s->host);
    if (s->proxy_protocol)
        json_key_u64(&w, SERVE_FIELD_PROXY_PROTOCOL, s->proxy_protocol);
    json_obj_end(&w);
    handler[w.len] = 0;
    return replace(c, SERVE_FIELD_TCP, s->port, handler);
}
static int confirm_remove(size_t count, const struct cli_serve *s)
{
    char msg[128];
    fmt(msg, sizeof msg, "Are you sure you want to delete %u handlers under port %s?",
        (unsigned)count, s->port);
    return count < 2 || s->yes || cli_yes_no(msg, 1);
}
static int remove_web(const struct cli_serve *s, struct serve_config *c, const char *hp)
{
    struct serve_view tcp = member(c, SERVE_FIELD_TCP, s->port);
    if (serve_config_member(tcp, SERVE_FIELD_TCP_FORWARD).json)
        return cli_fail(
            "failed to remove web serve: cannot remove web handler; currently serving TCP");
    struct serve_view handlers =
        serve_config_member(member(c, SERVE_FIELD_WEB, hp), SERVE_FIELD_HANDLERS);
    int specific = s->mount_set;
    if (!serve_config_nonempty(handlers) ||
        (specific && !serve_config_member(handlers, s->mount).json))
        return cli_fail("failed to remove web serve: handler does not exist");
    size_t cursor = 0, count = 0;
    while (serve_config_next(handlers, &cursor, NULL).json)
        count++;
    if (!specific && !confirm_remove(count, s))
        return 0;
    if (specific && count > 1) {
        const char *path[] = {SERVE_FIELD_WEB, hp, SERVE_FIELD_HANDLERS, s->mount, NULL};
        return cli_serve_replace(c, path, NULL);
    }
    return replace(c, SERVE_FIELD_WEB, hp, NULL) || replace(c, SERVE_FIELD_TCP, s->port, NULL) ||
        (!s->service[0] && replace(c, SERVE_FIELD_ALLOW_FUNNEL, hp, NULL));
}
static int remove_tcp(const struct cli_serve *s, struct serve_config *c)
{
    struct serve_view tcp = member(c, SERVE_FIELD_TCP, s->port);
    if (!tcp.json)
        return cli_fail("failed to remove TCP serve: serve config does not exist");
    if (serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTP)) ||
        serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTPS)))
        return cli_fail("failed to remove TCP serve: unable to remove; serving web, not TCP "
                        "forwarding on serve port %s",
                        s->port);
    return replace(c, SERVE_FIELD_TCP, s->port, NULL);
}
int cli_serve_edit(struct cli_serve *s, const char *target, const struct json_w *caps)
{
    struct serve_view view = serve_config_view(&s->config);
    const char *path[6];
    unsigned depth = 0;
    if (s->session[0]) {
        path[depth++] = SERVE_FIELD_FOREGROUND;
        path[depth++] = s->session;
        view = serve_config_member(serve_config_member(view, SERVE_FIELD_FOREGROUND), s->session);
    }
    if (s->service[0]) {
        path[depth++] = SERVE_FIELD_SERVICES;
        path[depth++] = s->service;
        view = serve_config_member(serve_config_member(view, SERVE_FIELD_SERVICES), s->service);
    }
    path[depth] = NULL;
    if (s->type == CLI_SERVE_TUN) {
        if (s->off) {
            if (!view.json)
                return cli_fail("failed to remove TUN serve: service does not exist");
            if (!serve_config_true(serve_config_member(view, SERVE_FIELD_TUN)))
                return cli_fail(
                    "failed to remove TUN serve: service is not being served in TUN mode");
            return cli_serve_replace(&s->config, path, NULL);
        }
        path[depth] = SERVE_FIELD_TUN;
        path[depth + 1] = NULL;
        return cli_serve_replace(&s->config, path, "true");
    }
    static struct serve_config scoped;
    const char *err =
        serve_config_parse(&scoped, view.json ? view.json : "{}", view.json ? view.len : 2);
    if (err)
        return cli_fail("%s", err);
    if (s->off && s->service[0] && !view.json)
        return cli_fail("service does not exist");
    char hp[SERVE_KEY_MAX];
    fmt(hp, sizeof hp, "%s:%s", s->host, s->port);
    int rc;
    if (s->off)
        rc = cli_serve_is_web(s->type) ? remove_web(s, &scoped, hp) : remove_tcp(s, &scoped);
    else
        rc = cli_serve_is_web(s->type) ? set_web(s, &scoped, hp, target, caps)
                                       : set_tcp(s, &scoped, target);
    if (rc)
        return rc;
    if (!s->off && !s->service[0]) {
        if (s->product == CLI_PRODUCT_SERVE && member(&scoped, SERVE_FIELD_ALLOW_FUNNEL, hp).json)
            fd_printf(2, "Removing Funnel for %s:%s\n", s->host, hp);
        if (replace(&scoped, SERVE_FIELD_ALLOW_FUNNEL, hp,
                    s->product == CLI_PRODUCT_FUNNEL ? "true" : NULL))
            return 1;
    }
    if (depth) {
        char raw[SERVE_JSON_MAX + 1];
        memcpy(raw, scoped.json, scoped.len);
        raw[scoped.len] = 0;
        return cli_serve_replace(&s->config, path, raw);
    }
    memcpy(&s->config, &scoped, sizeof scoped);
    return 0;
}

/* Match v1.104.7 validateServeConfigUpdate's listener and service conflicts.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "serveconfig/serve_config.h"
#include <string.h>

static const char *serve_type(struct serve_view v)
{
    if (serve_config_true(serve_config_member(v, SERVE_FIELD_HTTP)))
        return "http";
    if (serve_config_true(serve_config_member(v, SERVE_FIELD_HTTPS)))
        return "https";
    if (serve_config_member(v, SERVE_FIELD_TERMINATE_TLS).json)
        return "tls-terminated-tcp";
    if (serve_config_member(v, SERVE_FIELD_TCP_FORWARD).json)
        return "tcp";
    return "unknownServeType";
}
static const char *available_ports(struct serve_view old, struct serve_view tcp,
                                   char error[SERVE_ERROR_MAX])
{
    size_t cursor = 0;
    char port[SERVE_KEY_MAX];
    while (serve_config_next(tcp, &cursor, port).json)
        if (serve_config_tcp(old, port).json) {
            fmt(error, SERVE_ERROR_MAX, "listener already exists for port %s", port);
            return error;
        }
    return NULL;
}
static const char *port_type(struct serve_view old, struct serve_view at, const char *port,
                             const char *svc, char error[SERVE_ERROR_MAX])
{
    if (!old.json || !strcmp(serve_type(old), serve_type(at)))
        return NULL;
    fmt(error, SERVE_ERROR_MAX, "want to serve \"%s\", but port %s is already serving \"%s\"%s%s",
        serve_type(at), port, serve_type(old), *svc ? " for " : "", svc);
    return error;
}
static int has_handlers(struct serve_view v)
{
    return serve_config_nonempty(serve_config_member(v, SERVE_FIELD_TCP)) ||
        serve_config_nonempty(serve_config_member(v, SERVE_FIELD_WEB));
}
static const char *service_modes(struct serve_view incoming, char error[SERVE_ERROR_MAX])
{
    size_t cursor = 0;
    char name[SERVE_KEY_MAX];
    struct serve_view at, all = serve_config_member(incoming, SERVE_FIELD_SERVICES);
    while ((at = serve_config_next(all, &cursor, name)).json)
        if (serve_config_true(serve_config_member(at, SERVE_FIELD_TUN)) && has_handlers(at)) {
            fmt(error, SERVE_ERROR_MAX,
                "cannot configure TUN mode in combination with TCP or web handlers for %s", name);
            return error;
        }
    return NULL;
}
static const char *services(struct serve_view old, struct serve_view incoming,
                            char error[SERVE_ERROR_MAX])
{
    size_t cursor = 0;
    char svc[SERVE_KEY_MAX], port[SERVE_KEY_MAX];
    struct serve_view at, all = serve_config_member(incoming, SERVE_FIELD_SERVICES);
    while ((at = serve_config_next(all, &cursor, svc)).json) {
        int handlers = has_handlers(at);
        int tun = serve_config_true(serve_config_member(at, SERVE_FIELD_TUN));
        struct serve_view existing =
            serve_config_member(serve_config_member(old, SERVE_FIELD_SERVICES), svc);
        if (!existing.json)
            continue;
        size_t ports = 0;
        struct serve_view handler, tcp = serve_config_member(at, SERVE_FIELD_TCP);
        while ((handler = serve_config_next(tcp, &ports, port)).json) {
            const char *err =
                port_type(serve_config_member(serve_config_member(existing, SERVE_FIELD_TCP), port),
                          handler, port, svc, error);
            if (err)
                return err;
        }
        if (tun && has_handlers(existing)) {
            fmt(error, SERVE_ERROR_MAX,
                "cannot turn on TUN mode with existing TCP or web handlers for %s", svc);
            return error;
        }
        if (handlers && serve_config_true(serve_config_member(existing, SERVE_FIELD_TUN))) {
            fmt(error, SERVE_ERROR_MAX,
                "cannot add TCP or web handlers as TUN mode is enabled for %s", svc);
            return error;
        }
    }
    return NULL;
}
const char *serve_config_validate(struct serve_view old, struct serve_view incoming,
                                  char error[SERVE_ERROR_MAX])
{
    const char *err = service_modes(incoming, error);
    if (err || !old.json || *old.json == 'n')
        return err;
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], port[SERVE_KEY_MAX];
    struct serve_view at, fg = serve_config_member(incoming, SERVE_FIELD_FOREGROUND);
    while ((at = serve_config_next(fg, &cursor, key)).json) {
        if (serve_config_member(serve_config_member(old, SERVE_FIELD_FOREGROUND), key).json)
            continue;
        err = available_ports(old, serve_config_member(at, SERVE_FIELD_TCP), error);
        if (err)
            return err;
        size_t nested = 0;
        struct serve_view child, children = serve_config_member(at, SERVE_FIELD_FOREGROUND);
        while ((child = serve_config_next(children, &nested, NULL)).json) {
            err = available_ports(old, serve_config_member(child, SERVE_FIELD_TCP), error);
            if (err)
                return err;
        }
    }
    cursor = 0;
    struct serve_view tcp = serve_config_member(incoming, SERVE_FIELD_TCP);
    while (serve_config_next(tcp, &cursor, port).json) {
        if (serve_config_foreground_tcp(old, port).json) {
            fmt(error, SERVE_ERROR_MAX, "foreground listener already exists for port %s", port);
            return error;
        }
    }
    cursor = 0;
    while ((at = serve_config_next(tcp, &cursor, port)).json) {
        err = port_type(serve_config_tcp(old, port), at, port, "", error);
        if (err)
            return err;
    }
    return services(old, incoming, error);
}

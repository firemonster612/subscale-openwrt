/* Export services into the declarative services configuration format.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_netip.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_file.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_services.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

static int export_address(char out[SERVE_STRING_MAX + 32], char *address, const char *proto,
                          const char *service, const char *proxy)
{
    char *host, *port;
    const char *err = cli_netip_split_host_port(address, &host, &port);
    char quoted[4 * SERVE_STRING_MAX + 3];
    if (err) {
        flag_quote(quoted, sizeof quoted, proxy ? proxy : address);
        if (proxy)
            return cli_fail("service \"%s\": invalid proxy handler %s: address %s: %s", service,
                            quoted, address, err);
        return cli_fail("parse TCPForward=%s: address %s: %s", quoted, address, err);
    }
    unsigned number;
    err = cli_netip_parse_port(port, &number);
    if (err) {
        flag_quote(quoted, sizeof quoted, port);
        cli_fail("parse port %s: strconv.ParseUint: parsing %s: %s", quoted, quoted, err);
        return proxy ? cli_fail("service \"%s\": %s", service, cli_error_text()) : 1;
    }
    int v6 = strchr(host, ':') != NULL;
    fmt(out, SERVE_STRING_MAX + 32, "%s://%s%s%s:%u", proto, v6 ? "[" : "", host, v6 ? "]" : "",
        number);
    return 0;
}

static int advertised(struct cli_json_view list, const char *service)
{
    size_t cursor = 0;
    struct cli_json_view at;
    while ((at = cli_json_next(list, &cursor, NULL, 0)).json) {
        char name[128];
        if (!json_value_string(at.json, at.len, name, sizeof name) && !strcmp(name, service))
            return 1;
    }
    return 0;
}
/* The target a services file names for the handler on port, in out, or "" when that handler
 * neither serves a path nor proxies; 0, or cli_fail's 1. */
static int export_target(char out[SERVE_STRING_MAX + 32], struct serve_view svc,
                         const char *service, const char *suffix, const char *port,
                         struct serve_view tcp)
{
    *out = 0;
    char target[SERVE_STRING_MAX + 1];
    cli_json_text((struct cli_json_view){tcp.json, tcp.len}, SERVE_FIELD_TCP_FORWARD, target,
                  sizeof target);
    if (*target) {
        const char *proto =
            serve_config_member(tcp, SERVE_FIELD_TERMINATE_TLS).json ? "tls-terminated-tcp" : "tcp";
        if (!strncmp(target, LIT("unix:"))) {
            fmt(out, SERVE_STRING_MAX + 32, "%s://%s", proto, target);
            return 0;
        }
        return export_address(out, target, proto, service, NULL);
    }
    int https = serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTPS));
    if (!https && !serve_config_true(serve_config_member(tcp, SERVE_FIELD_HTTP)))
        return 0;
    char host[SERVE_KEY_MAX], hp[SERVE_KEY_MAX];
    cli_serve_service_host(host, service, suffix);
    fmt(hp, sizeof hp, "%s:%s", host, port);
    struct serve_view web = serve_config_member(serve_config_member(svc, SERVE_FIELD_WEB), hp);
    if (!web.json)
        return cli_fail("service \"%s\": HTTP/HTTPS is set but no handlers in config", service);
    struct serve_view h = serve_config_member(serve_config_member(web, SERVE_FIELD_HANDLERS), "/");
    if (!h.json)
        return cli_fail("service \"%s\": root handler not set", service);
    cli_json_text((struct cli_json_view){h.json, h.len}, SERVE_FIELD_PATH, target, sizeof target);
    if (*target) {
        fmt(out, SERVE_STRING_MAX + 32, "file://%s", target);
        return 0;
    }
    cli_json_text((struct cli_json_view){h.json, h.len}, SERVE_FIELD_PROXY, target, sizeof target);
    if (!*target)
        return 0;
    if (!strncmp(target, LIT("unix:"))) {
        fmt(out, SERVE_STRING_MAX + 32, "%s://%s", https ? "https" : "http", target);
        return 0;
    }
    const char *sep = strstr(target, "://");
    if (!sep) {
        char quoted[4 * SERVE_STRING_MAX + 3];
        flag_quote(quoted, sizeof quoted, target);
        return cli_fail("service \"%s\": invalid proxy handler %s", service, quoted);
    }
    char address[SERVE_STRING_MAX + 1], proto[SERVE_STRING_MAX + 1];
    fmt(proto, sizeof proto, "%.*s", (int)(sep - target), target);
    fmt_copy(address, sizeof address, sep + 3);
    if (export_address(out, address, proto, service, target))
        return 1;
    for (enum cli_serve_proto p = CLI_PROTO_HTTP; p < CLI_PROTO_FILE; p++)
        if (!strcmp(proto, cli_serve_proto_name(p)))
            return 0;
    if (!strcmp(proto, "file") || !strcmp(proto, "TUN"))
        fmt(out, SERVE_STRING_MAX + 32, !strcmp(proto, "file") ? "file://%s" : "TUN", address);
    else
        return cli_fail("json: error calling MarshalText for type *conffile.Target: unsupported "
                        "protocol");
    return 0;
}
static int export_service(struct json_w *w, struct serve_view svc, const char *name,
                          const char *suffix, struct cli_json_view prefs)
{
    json_key(w, "endpoints");
    if (serve_config_true(serve_config_member(svc, SERVE_FIELD_TUN))) {
        json_obj(w);
        json_key_str(w, "*", "TUN");
        json_obj_end(w);
    } else {
        struct serve_view tcp = serve_config_member(svc, SERVE_FIELD_TCP), at;
        size_t cursor = 0;
        char port[SERVE_KEY_MAX];
        int any = 0;
        while ((at = serve_config_next(tcp, &cursor, port)).json) {
            char target[SERVE_STRING_MAX + 32];
            if (export_target(target, svc, name, suffix, port, at))
                return 1;
            if (!*target)
                continue;
            if (!any++)
                json_obj(w);
            char source[16];
            fmt(source, sizeof source, "tcp:%s", port);
            json_key_str(w, source, target);
        }
        if (any)
            json_obj_end(w);
        else
            json_null(w);
    }
    if (!advertised(prefs, name))
        json_key_bool(w, "advertised", 0);
    return 0;
}
int cli_serve_export_services(const struct cli_serve *s)
{
    int all = !s->service[0];
    struct lc_response r;
    char prefs[IPN_PREFS_INDENTED + 1]; /* read after the status request reuses lc_get's buffer */
    if (lc_get_into("/localapi/v0/prefs", prefs, sizeof prefs, &r))
        return 1;
    struct cli_json_view list = cli_json_get(cli_json_object(r.body, r.len), "AdvertiseServices");
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    if (!st)
        return 1;
    static char text[SERVE_JSON_MAX * 2];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    struct serve_view services =
        serve_config_member(serve_config_view(&s->config), SERVE_FIELD_SERVICES);
    struct serve_view svc = serve_config_member(services, s->service);
    json_obj(&w);
    if (all || svc.json)
        json_key_str(&w, "version", CLI_SERVICES_FILE_VERSION);
    if (all && serve_config_nonempty(services)) {
        json_key(&w, "services");
        json_obj(&w);
        size_t len;
        char key[SERVE_KEY_MAX];
        const char *after = NULL, *raw;
        while ((
            raw = json_value_next_key(services.json, services.len, after, key, sizeof key, &len))) {
            after = key;
            json_key(&w, key);
            json_obj(&w);
            if (export_service(&w, (struct serve_view){raw, len}, key, st->magic_dns_suffix, list))
                return 1;
            json_obj_end(&w);
        }
        json_obj_end(&w);
    } else if (!all && svc.json && export_service(&w, svc, s->service, st->magic_dns_suffix, list))
        return 1;
    json_obj_end(&w);
    if (w.overflow || cli_out_json(text, w.len, "  ", ""))
        return cli_fail("services config exceeds CLI limit");
    cli_out(LIT("\n"));
    return 0;
}

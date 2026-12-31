/* Dispatch the web CLI's login API and enforce the reference's same-origin rules.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_web.h"
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

void cli_web_metric(const char *name)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    char body[160];
    size_t len = fmt(body, sizeof body,
                     "[{\"name\":\"%s\",\"type\":\"counter\",\"value\":1,\"op\":\"add\"}]", name);
    struct lc_response r;
    (void)lc_post("/localapi/v0/upload-client-metrics", body, len, 200, &r);
    cli_clear_error();
}

static int csrf_allowed(struct cli_web_request *r)
{
    if (!strcmp(r->method, "GET") || !strcmp(r->method, "HEAD") || !strcmp(r->method, "OPTIONS"))
        return 1;
    if (!strcmp(r->fetch_site, "same-origin"))
        return 1;
    char error[1024], quoted[sizeof r->origin * 2];
    struct url_http origin;
    const char *host = *r->server->origin ? r->server->origin : r->host;
    if (*r->fetch_site) {
        flag_quote(quoted, sizeof quoted, r->fetch_site);
        fmt(error, sizeof error, "CSRF request denied with Sec-Fetch-Site %s", quoted);
    } else if (!*r->host) {
        fmt_copy(error, sizeof error, "CSRF request denied with no Host header");
    } else if (!*r->origin) {
        fmt_copy(error, sizeof error, "CSRF request denied with no Origin header");
    } else if (url_http_split(&origin, r->origin)) {
        flag_quote(quoted, sizeof quoted, r->origin);
        fmt(error, sizeof error, "CSRF request denied with %s Origin %s",
            strpbrk(r->origin, ":/") ? "invalid" : "no host in the", quoted);
    } else if (strlen(host) == origin.authority_len &&
               !memcmp(host, origin.authority, origin.authority_len)) {
        return 1;
    } else {
        fmt(error, sizeof error,
            "CSRF request denied with mismatched Origin \"%.*s\" and Host \"%s\"",
            (int)origin.authority_len, origin.authority, host);
    }
    cli_web_error(r, 403, error);
    return 0;
}

static void metrics(struct cli_web_request *r)
{
    struct lc_response res = {0};
    const struct lc_request q = {
        .method = r->method,
        .path = "/localapi/v0/usermetrics",
        .body = r->body,
        .length = (int64_t)r->body_len,
    };
    if (lc_expect(&q, 200, &res))
        cli_web_error(r, res.status ? res.status : 500, cli_error_text());
    else
        cli_web_reply(r, 200, "text/plain;version=0.0.4;charset=utf-8", res.body, res.len);
}

/* Linux detection order from version/distro/distro.go, through Unraid. */
enum cli_web_distro cli_web_distro(void)
{
    static const struct {
        const char *path;
        enum cli_web_distro distro;
        int dir;
    } markers[] = {
        {"/usr/syno", WEB_DISTRO_SYNOLOGY, 1},
        {"/usr/local/bin/freenas-debug", WEB_DISTRO_OTHER, 0},
        {"/usr/bin/ubnt-device-info", WEB_DISTRO_OTHER, 0},
        {"/opt/google/cros-containers/bin/garcon", WEB_DISTRO_OTHER, 0},
        {"/etc/debian_version", WEB_DISTRO_OTHER, 0},
        {"/etc/arch-release", WEB_DISTRO_OTHER, 0},
        {"/etc/openwrt_version", WEB_DISTRO_OTHER, 0},
        {"/run/current-system/sw/bin/nixos-version", WEB_DISTRO_OTHER, 0},
        {"/etc/config/uLinux.conf", WEB_DISTRO_QNAP, 0},
        {"/gokrazy", WEB_DISTRO_OTHER, 1},
        {"/usr/local/wdmcserver/bin/wdmc.xml", WEB_DISTRO_OTHER, 0},
        {"/usr/sbin/wd_crontab.sh", WEB_DISTRO_OTHER, 0},
        {"/etc/unraid-version", WEB_DISTRO_UNRAID, 0},
    };
    for (size_t i = 0; i < sizeof markers / sizeof markers[0]; i++) {
        struct stat st;
        if (!stat(markers[i].path, &st) && (!markers[i].dir || S_ISDIR(st.st_mode)))
            return markers[i].distro;
    }
    return WEB_DISTRO_OTHER;
}

static int platform_auth_required(void)
{
    enum cli_web_distro distro = cli_web_distro();
    return distro == WEB_DISTRO_SYNOLOGY || distro == WEB_DISTRO_QNAP;
}

void cli_web_api(struct cli_web_request *r, const char *path)
{
    const int get = !strcmp(r->method, "GET"), post = !strcmp(r->method, "POST");
    if (!strcmp(path, "/metrics")) {
        metrics(r);
    } else if (get &&
               (!strcmp(path, "/api/auth/session/new") ||
                !strcmp(path, "/api/auth/session/wait"))) {
        cli_web_auth(r, path);
    } else if (platform_auth_required()) {
        cli_web_error(r, 401, "not authorized");
    } else if (get && !strcmp(path, "/api/auth")) {
        cli_web_auth(r, NULL);
    } else if (csrf_allowed(r)) {
        if (get && !strcmp(path, "/api/data"))
            cli_web_data(r);
        else if (post && !strcmp(path, "/api/up"))
            cli_web_up(r);
        else if (post && !strcmp(path, "/api/device-details-click")) {
            cli_web_metric("web_client_device_details_click");
            cli_web_reply(r, 200, "text/plain; charset=utf-8", LIT("{}"));
        } else
            cli_web_error(r, 404, "invalid endpoint or method");
    }
}

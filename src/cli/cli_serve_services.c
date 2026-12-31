/* Manage service advertisement preferences and the service CLI subcommands.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_serve_services.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

void cli_serve_advertise_begin(struct json_w *w, char *body, size_t cap)
{
    json_w_init(w, body, cap);
    json_obj(w);
    json_key_bool(w, "AdvertiseServicesSet", 1);
    json_key(w, "AdvertiseServices");
    json_arr(w);
}
int cli_serve_advertise_patch(struct json_w *w)
{
    json_arr_end(w);
    json_obj_end(w);
    if (w->overflow)
        return cli_fail("advertised services exceed CLI limit");
    const struct lc_request q = {
        .method = "PATCH", .path = "/localapi/v0/prefs", .body = w->buf, .length = (int64_t)w->len};
    struct lc_response r;
    return lc_expect(&q, 200, &r);
}
int cli_serve_services_pref(const char *name, enum cli_service_advertising change)
{
    struct lc_response r;
    if (lc_get("/localapi/v0/prefs", &r))
        return cli_fail("error getting prefs: %s", cli_error_text());
    struct cli_json_view list = cli_json_get(cli_json_object(r.body, r.len), "AdvertiseServices");
    size_t cursor = 0;
    struct cli_json_view at;
    int found = 0;
    char body[1024];
    struct json_w w;
    cli_serve_advertise_begin(&w, body, sizeof body);
    while ((at = cli_json_next(list, &cursor, NULL, 0)).json) {
        char svc[128];
        if (json_value_string(at.json, at.len, svc, sizeof svc))
            return cli_fail("invalid advertised service");
        if (!strcmp(svc, name)) {
            found = 1;
            if (change == CLI_SERVICE_DROP)
                continue;
        }
        json_str(&w, svc, strlen(svc));
    }
    if (change == CLI_SERVICE_ADVERTISE && !found) {
        json_str(&w, name, strlen(name));
    }

    if (found == (change == CLI_SERVICE_ADVERTISE))
        return 0;
    return cli_serve_advertise_patch(&w);
}
static int service_arg(int argc, char **argv)
{
    if (!argc)
        return cli_fail("try `tailscale --help` for usage info");
    if (argc != 1) {
        fd_printf(2, "error: invalid number of arguments\n\n");
        return cli_fail("try `tailscale --help` for usage info");
    }
    return cli_service_name_valid(argv[0]) ? cli_fail("invalid service name: %s", cli_error_text())
                                           : 0;
}
int cli_serve_drain(int argc, char **argv)
{
    return service_arg(argc, argv) ? 1 : cli_serve_services_pref(argv[0], CLI_SERVICE_DROP);
}
int cli_serve_advertise(int argc, char **argv)
{
    if (!argc)
        return cli_fail("error: missing service name argument");
    return service_arg(argc, argv) ? 1 : cli_serve_services_pref(argv[0], CLI_SERVICE_ADVERTISE);
}
int cli_serve_clear(int argc, char **argv)
{
    if (service_arg(argc, argv))
        return 1;
    struct cli_serve s = {0};
    if (cli_serve_load(&s))
        return cli_fail("error getting serve config: %s", cli_error_text());
    struct serve_view services =
        serve_config_member(serve_config_view(&s.config), SERVE_FIELD_SERVICES);
    if (!serve_config_member(services, argv[0]).json) {
        cli_log_time();
        fd_printf(2, "service %s not found in serve config, nothing to clear\n", argv[0]);
        return 0;
    }
    const char *path[] = {SERVE_FIELD_SERVICES, argv[0], NULL};
    if (cli_serve_replace(&s.config, path, NULL))
        return 1;
    if (cli_serve_services_pref(argv[0], CLI_SERVICE_DROP))
        return cli_fail("error removing service %s from prefs: %s", argv[0], cli_error_text());
    return cli_serve_save(&s);
}
static int service_flags(struct cli_serve *s)
{
    const char *service = cli_flag_str("service", "");
    int all = cli_flag_bool("all", 0);
    if (all && *service)
        return cli_fail("cannot specify both --all and --service");
    if (!all && !*service)
        return cli_fail("must specify either --service=svc:<service-name> or --all");
    fmt_copy(s->service, sizeof s->service, service);
    return cli_serve_service_flag(service);
}
int cli_serve_get_config(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    static struct cli_serve s;
    memset(&s, 0, sizeof s);
    if (cli_serve_load(&s) || service_flags(&s))
        return 1;
    return cli_serve_export_services(&s);
}
int cli_serve_set_config(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("must specify filename");
    static struct cli_serve s;
    memset(&s, 0, sizeof s);
    if (service_flags(&s))
        return 1;
    return cli_serve_apply_service_file(&s, argv[0]);
}

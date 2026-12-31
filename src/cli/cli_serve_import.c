/* Apply a services configuration file, declarative or legacy, as `serve set-config` does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/go_errno.h"
#include "cli/cli.h"
#include "cli/cli_scratch.h"
#include "cli/cli_serve_file.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_services.h"
#include "cli/cli_status.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Includes formatting and comments. The applied ServeConfig has its own JSON limit. */
enum {
    CLI_SERVICES_FILE_MAX = 64 * 1024
};

static int read_config(const char *file, char *text, size_t *len)
{
    int fd = open(file, O_RDONLY);
    if (fd < 0)
        return cli_fail("open %s: %s", file, go_errno_text(errno));
    *len = 0;
    while (*len <= CLI_SERVICES_FILE_MAX) {
        ssize_t n = read(fd, text + *len, CLI_SERVICES_FILE_MAX + 1 - *len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            int error = errno;
            close(fd);
            return cli_fail("read %s: %s", file, go_errno_text(error));
        }
        if (!n)
            break;
        *len += (size_t)n;
    }
    close(fd);
    if (*len > CLI_SERVICES_FILE_MAX)
        return cli_fail("services config exceeds %u bytes", CLI_SERVICES_FILE_MAX);
    return 0;
}
/* serveTypeFromConfString. */
static const enum cli_serve_type proto_types[] = {
    [CLI_PROTO_HTTP] = CLI_SERVE_HTTP,
    [CLI_PROTO_HTTPS] = CLI_SERVE_HTTPS,
    [CLI_PROTO_HTTPS_INSECURE] = CLI_SERVE_HTTPS,
    [CLI_PROTO_TCP] = CLI_SERVE_TCP,
    [CLI_PROTO_TLS_TERMINATED_TCP] = CLI_SERVE_TLS,
    [CLI_PROTO_FILE] = CLI_SERVE_HTTPS,
    [CLI_PROTO_TUN] = CLI_SERVE_TUN,
};
/* Serve each source port, mapped one to one onto the destination's ports. */
static int apply_endpoint(struct cli_serve *s, const struct cli_serve_endpoint *e)
{
    s->type = proto_types[e->proto];
    if (e->proto == CLI_PROTO_TUN)
        return cli_serve_edit(s, "", NULL);
    if (e->source_proto != CLI_SOURCE_TCP)
        return cli_fail("service \"%s\": source ports must be TCP", s->service);
    int path = e->proto == CLI_PROTO_FILE || cli_serve_unix_socket(e);
    int ipv6 = strchr(e->destination, ':') != NULL;
    for (unsigned port = e->source.first; port <= e->source.last; port++) {
        char target[SERVE_STRING_MAX + 1];
        unsigned dest_port = e->ports.first + port - e->source.first;
        if (path)
            fmt_copy(target, sizeof target, e->destination);
        else if (ipv6)
            fmt(target, sizeof target, "%s://[%s]:%u", cli_serve_proto_name(e->proto),
                e->destination, dest_port);
        else
            fmt(target, sizeof target, "%s://%s:%u", cli_serve_proto_name(e->proto), e->destination,
                dest_port);
        fmt(s->port, sizeof s->port, "%u", port);
        if (cli_serve_edit(s, target, NULL))
            return cli_fail("service \"%s\": %s", s->service, cli_error_text());
    }
    return 0;
}
static int apply_services(struct cli_serve *s, const struct cli_services_file *f,
                          const char *suffix)
{
    for (unsigned i = 0; i < f->count; i++) {
        const struct cli_serve_details *svc = &f->services[i];
        fmt_copy(s->service, sizeof s->service, svc->name);
        cli_serve_service_host(s->host, s->service, suffix);
        fmt(s->mount, sizeof s->mount, "/");
        for (unsigned j = 0; j < svc->count; j++)
            if (apply_endpoint(s, &svc->endpoints[j]))
                return 1;
    }
    return 0;
}
/* Copy a raw ServeConfig's services, warning that the format is deprecated and naming the
 * node-level fields it drops. */
static int apply_legacy(struct cli_serve *s, const struct cli_services_file *f, const char *file)
{
    int all = !s->service[0];
    fd_printf(
        2,
        "Warning: \"%s\" is in the legacy raw serve config format (as emitted by `tailscale serve "
        "status --json`), which is deprecated for set-config. Applying its services only. To "
        "migrate, run `tailscale serve get-config` to save your configuration in the supported "
        "format; see https://tailscale.com/kb/1589/tailscale-services-configuration-file\n",
        file);
    struct serve_view v = serve_config_view(&f->config);
    char key[SERVE_KEY_MAX];
    const char *after = NULL;
    size_t len;
    int any = 0;
    while (json_value_next_key(v.json, v.len, after, key, sizeof key, &len)) {
        after = key;
        if (!strcmp(key, SERVE_FIELD_SERVICES))
            continue;
        fd_printf(2, "%s%s",
                  any++ ? ", "
                        : "Warning: ignoring node-level fields not supported by set-config: ",
                  key);
    }
    if (any)
        fd_printf(2, "\n");
    struct serve_view services = serve_config_member(v, SERVE_FIELD_SERVICES);
    struct serve_view value = all ? services : serve_config_member(services, s->service);
    if (!all && !value.json)
        return cli_fail("service \"%s\" not found in \"%s\"", s->service, file);
    if (!value.json)
        return 0;
    char json[SERVE_JSON_MAX];
    fmt(json, sizeof json, "%.*s", (int)value.len, value.json);
    const char *path[] = {SERVE_FIELD_SERVICES, all ? NULL : s->service, NULL};
    return cli_serve_replace(&s->config, path, json);
}
/* --all makes the file's advertised services the whole list; --service adds its service. */
static int advertise(const struct cli_services_file *f, const char *single)
{
    char body[1024];
    struct json_w w;
    cli_serve_advertise_begin(&w, body, sizeof body);
    for (unsigned i = 0; i < f->count; i++) {
        const char *name = f->services[i].name;
        if (!f->services[i].advertised || (single && strcmp(name, single) != 0))
            continue;
        if (single)
            return cli_serve_services_pref(single, CLI_SERVICE_ADVERTISE);
        json_str(&w, name, strlen(name));
    }
    return single ? 0 : cli_serve_advertise_patch(&w);
}

int cli_serve_apply_service_file(struct cli_serve *s, const char *file)
{
    int all = !s->service[0];
    static struct cli_services_file f;
    char *text = cli_scratch_take();
    size_t len = 0;
    int bad = read_config(file, text, &len) ||
        cli_services_file_decode(&f, text, len, all ? "" : s->service);
    cli_scratch_give();
    if (bad)
        return cli_fail("could not read config from file \"%s\": %s", file, cli_error_text());
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
    if (!st)
        return cli_fail("getting client status: %s", cli_error_text());
    char suffix[SERVE_KEY_MAX];
    fmt_copy(suffix, sizeof suffix, st->magic_dns_suffix);
    if (cli_serve_load(s))
        return cli_fail("getting current serve config: %s", cli_error_text());
    const char *path[] = {SERVE_FIELD_SERVICES, all ? NULL : s->service, NULL};
    if (cli_serve_replace(&s->config, path, NULL))
        return 1;
    if (f.legacy ? apply_legacy(s, &f, file) : apply_services(s, &f, suffix))
        return 1;
    if (advertise(&f, all ? NULL : s->service))
        return 1;
    return cli_serve_save(s);
}

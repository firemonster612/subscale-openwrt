/* Decode services configuration files as conffile.LoadServicesConfig and loadConfigV0 do:
 * every member's type, then each service's endpoints, before set-config changes anything.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_serve_file.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

/* A JSON pointer to an endpoint: "/services/<name>/endpoints/<source>". */
enum {
    POINTER_MAX = 4 * SERVE_KEY_MAX + 32
};
static int over_limit(void)
{
    return cli_fail("services config exceeds CLI limit");
}
/* jsonv2's error for a value of the wrong JSON kind. */
static int wrong_kind(struct serve_view v, const char *go_type, const char *pointer)
{
    cli_fail("json: cannot unmarshal JSON %s into Go %s", json_value_kind(v.json), go_type);
    if (!*pointer)
        return 1;
    char quoted[4 * POINTER_MAX + 3];
    flag_quote(quoted, sizeof quoted, pointer);
    return cli_fail("%s within %s", cli_error_text(), quoted);
}
/* jsonv2's RejectUnknownMembers error; pointer is "" at the top level. */
static int unknown_member(const char *go_type, const char *key, const char *pointer)
{
    char quoted[4 * POINTER_MAX + 3];
    flag_quote(quoted, sizeof quoted, key);
    cli_fail("json: cannot unmarshal JSON string into Go conffile.%s: unknown object member "
             "name %s",
             go_type, quoted);
    if (!*pointer)
        return 1;
    flag_quote(quoted, sizeof quoted, pointer);
    return cli_fail("%s within %s", cli_error_text(), quoted);
}
static const char *keep_key(struct cli_services_file *f, const char *key)
{
    size_t n = strlen(key) + 1;
    if (n > sizeof f->strings - f->used)
        return NULL;
    char *out = memcpy(f->strings + f->used, key, n);
    f->used += n;
    return out;
}
static char *keep_string(struct cli_services_file *f, struct serve_view v)
{
    char *out = f->strings + f->used;
    size_t len;
    if (json_value_string_n(v.json, v.len, out, sizeof f->strings - f->used, &len) ||
        memchr(out, 0, len))
        return NULL;
    f->used += len + 1;
    return out;
}

static int decode_endpoints(struct cli_services_file *f, struct cli_serve_details *svc,
                            struct serve_view v, const char *base)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], pointer[POINTER_MAX];
    struct serve_view at;
    while ((at = serve_config_next(v, &cursor, key)).json) {
        size_t used = fmt(pointer, sizeof pointer, "%s/endpoints", base);
        json_value_pointer_append(pointer, used, sizeof pointer, key);
        if (svc->count == CLI_SERVE_ENDPOINTS_MAX)
            return over_limit();
        struct cli_serve_endpoint *e = &svc->endpoints[svc->count++];
        if (cli_serve_parse_source(key, e))
            return cli_fail("json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange "
                            "within \"%s\": %s",
                            pointer, cli_error_text());
        if (*at.json != '"')
            return wrong_kind(at, "string", pointer);
        char *text = keep_string(f, at);
        if (!text)
            return over_limit();
        if (cli_serve_parse_target(text, e))
            return cli_fail("json: cannot unmarshal into Go conffile.Target within \"%s\": %s",
                            pointer, cli_error_text());
    }
    return 0;
}
/* opt.Bool's UnmarshalJSON; unset and null both mean advertise. */
static int decode_advertised(struct serve_view v, const char *pointer, uint8_t *advertised)
{
    *advertised = *v.json != 'f';
    if (*v.json == 't' || *v.json == 'f' || *v.json == 'n')
        return 0;
    char raw[SERVE_KEY_MAX], quoted[2 * SERVE_KEY_MAX];
    fmt(raw, sizeof raw, "%.*s", (int)v.len, v.json);
    flag_quote(quoted, sizeof quoted, raw);
    wrong_kind(v, "opt.Bool", pointer);
    return cli_fail("%s: invalid opt.Bool value %s", cli_error_text(), quoted);
}
/* One conffile.ServiceDetailsFile at pointer base, "" for the file of --service. */
static int decode_details(struct cli_services_file *f, struct cli_serve_details *svc,
                          struct serve_view v, const char *base)
{
    if (*v.json != '{')
        return wrong_kind(v, "conffile.ServiceDetailsFile", base);
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], pointer[POINTER_MAX];
    struct serve_view at;
    while ((at = serve_config_next(v, &cursor, key)).json) {
        size_t used = fmt_copy(pointer, sizeof pointer, base);
        json_value_pointer_append(pointer, used, sizeof pointer, key);
        int null = *at.json == 'n';
        if (!strcmp(key, "version")) {
            if (*at.json != '"' && !null)
                return wrong_kind(at, "string", pointer);
            svc->versioned = *at.json == '"' && at.len > 2;
        } else if (!strcmp(key, "endpoints")) {
            if (*at.json != '{' && !null)
                return wrong_kind(at, "map[*tailcfg.ProtoPortRange]*conffile.Target", pointer);
            svc->has_endpoints = !null;
            if (!null && decode_endpoints(f, svc, at, base))
                return 1;
        } else if (!strcmp(key, "advertised")) {
            if (decode_advertised(at, pointer, &svc->advertised))
                return 1;
        } else
            return unknown_member("ServiceDetailsFile", key, base);
    }
    return 0;
}

static int overlapping(const struct cli_serve_details *svc, unsigned i)
{
    struct cli_port_range r = svc->endpoints[i].source;
    for (unsigned j = 0; j < i; j++) {
        struct cli_port_range seen = svc->endpoints[j].source;
        if (seen.first > r.last || r.first > seen.last)
            continue;
        char a[CLI_PORT_RANGE_TEXT], b[CLI_PORT_RANGE_TEXT];
        cli_port_range_text(a, seen);
        cli_port_range_text(b, r);
        return cli_fail("service \"%s\": source port ranges \"%s\" and \"%s\" overlap", svc->name,
                        a, b);
    }
    return 0;
}
/* loadConfigV0's checks of one service's endpoints. */
static int check_endpoints(const struct cli_serve_details *svc)
{
    if (!svc->has_endpoints)
        return cli_fail("service \"%s\": missing \"endpoints\" field", svc->name);
    int tun = 0, other = 0;
    unsigned tcp_ports = 0;
    for (unsigned i = 0; i < svc->count; i++) {
        const struct cli_serve_endpoint *e = &svc->endpoints[i];
        if (e->proto == CLI_PROTO_TUN) {
            if (e->source_proto != CLI_SOURCE_ANY || !cli_port_range_any(e->source))
                return cli_fail(
                    "service \"%s\": destination \"TUN\" can only be used with source \"*\"",
                    svc->name);
            tun = 1;
        } else {
            if (!cli_serve_unix_socket(e) &&
                e->source.last - e->source.first != e->ports.last - e->ports.first)
                return cli_fail(
                    "service \"%s\": source and destination port ranges must be of equal size",
                    svc->name);
            other = 1;
            if (e->source_proto == CLI_SOURCE_TCP)
                tcp_ports += (unsigned)e->source.last - e->source.first + 1;
        }
        if (tun && other)
            return cli_fail("service \"%s\": cannot mix TUN mode with non-TUN mode", svc->name);
        if (overlapping(svc, i))
            return 1;
    }
    if (tcp_ports > SERVE_TCP_MAX)
        return cli_fail("service \"%s\": more than %u TCP ports", svc->name, SERVE_TCP_MAX);
    return 0;
}
static struct cli_serve_details *add_service(struct cli_services_file *f, const char *name)
{
    if (f->count == SERVE_SERVICES_MAX)
        return NULL;
    struct cli_serve_details *svc = &f->services[f->count];
    *svc = (struct cli_serve_details){.name = keep_key(f, name), .advertised = 1};
    if (!svc->name)
        return NULL;
    f->count++;
    return svc;
}
/* The "services" map of a file for --all. A null service fails as one without endpoints;
 * the reference dereferences it. */
static int decode_service_map(struct cli_services_file *f, struct serve_view map)
{
    size_t cursor = 0;
    char name[SERVE_KEY_MAX], base[2 * SERVE_KEY_MAX + 16] = "/services";
    struct serve_view at;
    while ((at = serve_config_next(map, &cursor, name)).json) {
        struct cli_serve_details *svc = add_service(f, name);
        if (!svc)
            return over_limit();
        json_value_pointer_append(base, sizeof "/services" - 1, sizeof base, name);
        if (*at.json != 'n' && decode_details(f, svc, at, base))
            return 1;
    }
    return 0;
}
static int decode_all(struct cli_services_file *f, struct serve_view root)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at;
    while ((at = serve_config_next(root, &cursor, key)).json) {
        if (!strcmp(key, "version"))
            continue;
        if (strcmp(key, "services") != 0)
            return unknown_member("ServicesConfigFile", key, "");
        if (*at.json != '{' && *at.json != 'n')
            return wrong_kind(at, "map[tailcfg.ServiceName]*conffile.ServiceDetailsFile",
                              "/services");
        if (*at.json == '{' && decode_service_map(f, at))
            return 1;
    }
    for (unsigned i = 0; i < f->count; i++) {
        const struct cli_serve_details *svc = &f->services[i];
        if (svc->versioned)
            return cli_fail("services cannot be versioned separately from config file");
        if (cli_service_name_valid(svc->name) || check_endpoints(svc))
            return 1;
    }
    return 0;
}
static int decode_one(struct cli_services_file *f, struct serve_view root, const char *service)
{
    struct cli_serve_details *svc = add_service(f, service);
    if (!svc)
        return over_limit();
    return decode_details(f, svc, root, "") || check_endpoints(svc);
}
/* A version-less file: the raw ServeConfig `serve status --json` prints. */
static int decode_legacy(struct cli_services_file *f, struct serve_view root)
{
    if (serve_config_member(root, "services").json || serve_config_member(root, "endpoints").json)
        return cli_fail("config file looks like a Services configuration file but is missing "
                        "the required \"version\" field");
    const char *err = serve_config_parse(&f->config, root.json, root.len);
    if (err && !strcmp(err, "invalid serve config")) {
        char error[CLI_ERROR_MAX];
        serve_schema_type_error(root, error, sizeof error);
        return cli_fail("could not parse serve config: %s", error);
    }
    if (err)
        return cli_fail("could not parse serve config: %s", err);
    f->legacy = 1;
    struct serve_view services =
        serve_config_member(serve_config_view(&f->config), SERVE_FIELD_SERVICES);
    size_t cursor = 0;
    char name[SERVE_KEY_MAX];
    while (serve_config_next(services, &cursor, name).json)
        if (!add_service(f, name))
            return over_limit();
    return 0;
}
int cli_services_file_decode(struct cli_services_file *f, char *text, size_t len,
                             const char *service)
{
    f->legacy = 0;
    f->count = 0;
    f->used = 0;
    struct serve_view root;
    if (cli_serve_file_scan(text, len, &root))
        return 1;
    if (*root.json != '{' && *root.json != 'n') {
        wrong_kind(root, "struct { Version string \"json:\\\"version\\\"\" }", "");
        return cli_fail("could not parse config file version: %s", cli_error_text());
    }
    struct serve_view version = serve_config_member(root, "version");
    char name[SERVE_JSON_MAX] = "";
    if (version.json && *version.json != 'n' && *version.json != '"') {
        wrong_kind(version, "string", "/version");
        return cli_fail("could not parse config file version: %s", cli_error_text());
    }
    if (version.json && *version.json == '"') {
        size_t n;
        if (json_value_string_n(version.json, version.len, name, sizeof name, &n))
            return cli_fail("unsupported config file version %.*s", (int)version.len, version.json);
        if (memchr(name, 0, n))
            return over_limit();
    }
    if (!*name)
        return decode_legacy(f, root);
    if (strcmp(name, CLI_SERVICES_FILE_VERSION) != 0) {
        char quoted[CLI_ERROR_MAX];
        flag_quote(quoted, sizeof quoted, name);
        return cli_fail("unsupported config file version %s", quoted);
    }
    return *service ? decode_one(f, root, service) : decode_all(f, root);
}

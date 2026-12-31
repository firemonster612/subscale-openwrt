/* The v1.104.7 ServeConfig schema and its JSON type checks.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include "serveconfig/serve_schema_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

static const struct serve_field config_fields[] = {
    {SERVE_FIELD_TCP, SERVE_KIND_TCP_MAP},
    {SERVE_FIELD_WEB, SERVE_KIND_WEB_MAP},
    {SERVE_FIELD_SERVICES, SERVE_KIND_SERVICE_MAP},
    {SERVE_FIELD_ALLOW_FUNNEL, SERVE_KIND_FUNNEL_MAP},
    {SERVE_FIELD_FOREGROUND, SERVE_KIND_FOREGROUND_MAP}};
static const struct serve_field service_fields[] = {{SERVE_FIELD_TCP, SERVE_KIND_TCP_MAP},
                                                    {SERVE_FIELD_WEB, SERVE_KIND_WEB_MAP},
                                                    {SERVE_FIELD_TUN, SERVE_KIND_BOOL}};
static const struct serve_field tcp_fields[] = {{SERVE_FIELD_HTTPS, SERVE_KIND_BOOL},
                                                {SERVE_FIELD_HTTP, SERVE_KIND_BOOL},
                                                {SERVE_FIELD_TCP_FORWARD, SERVE_KIND_STRING},
                                                {SERVE_FIELD_TERMINATE_TLS, SERVE_KIND_STRING},
                                                {SERVE_FIELD_PROXY_PROTOCOL, SERVE_KIND_INTEGER}};
static const struct serve_field web_fields[] = {{SERVE_FIELD_HANDLERS, SERVE_KIND_HANDLER_MAP}};
static const struct serve_field handler_fields[] = {{SERVE_FIELD_PATH, SERVE_KIND_STRING},
                                                    {SERVE_FIELD_PROXY, SERVE_KIND_STRING},
                                                    {SERVE_FIELD_TEXT, SERVE_KIND_STRING},
                                                    {SERVE_FIELD_ACCEPT_APP_CAPS, SERVE_KIND_CAPS},
                                                    {SERVE_FIELD_REDIRECT, SERVE_KIND_STRING}};

#define FIELDS(list) .fields = (list), .count = sizeof(list) / sizeof((list)[0])
/* Each object kind's members in Go's marshal order, and each map kind's entry kind and
 * bound. */
static const struct serve_kind_info kinds[] = {
    [SERVE_KIND_CONFIG] = {FIELDS(config_fields)},
    [SERVE_KIND_SERVICE] = {FIELDS(service_fields)},
    [SERVE_KIND_TCP] = {FIELDS(tcp_fields)},
    [SERVE_KIND_WEB] = {FIELDS(web_fields)},
    [SERVE_KIND_HANDLER] = {FIELDS(handler_fields)},
    [SERVE_KIND_TCP_MAP] = {.item = SERVE_KIND_TCP, .cap = SERVE_TCP_MAX},
    [SERVE_KIND_WEB_MAP] = {.item = SERVE_KIND_WEB, .cap = SERVE_WEB_MAX},
    [SERVE_KIND_SERVICE_MAP] = {.item = SERVE_KIND_SERVICE, .cap = SERVE_SERVICES_MAX},
    [SERVE_KIND_FUNNEL_MAP] = {.item = SERVE_KIND_BOOL, .cap = SERVE_FUNNEL_MAX},
    [SERVE_KIND_FOREGROUND_MAP] = {.item = SERVE_KIND_CONFIG, .cap = SERVE_FOREGROUND_MAX},
    [SERVE_KIND_HANDLER_MAP] = {.item = SERVE_KIND_HANDLER, .cap = SERVE_HANDLERS_MAX},
};
#undef FIELDS

#ifndef UTS_OMIT_SERVE
const struct serve_kind_info *serve_schema_kind(enum serve_kind kind)
{
    return &kinds[kind];
}
#endif

static const char *const go_types[] = {
    [SERVE_KIND_CONFIG] = "ipn.ServeConfig",
    [SERVE_KIND_SERVICE] = "ipn.ServiceConfig",
    [SERVE_KIND_TCP] = "ipn.TCPPortHandler",
    [SERVE_KIND_WEB] = "ipn.WebServerConfig",
    [SERVE_KIND_HANDLER] = "ipn.HTTPHandler",
    [SERVE_KIND_TCP_MAP] = "map[uint16]*ipn.TCPPortHandler",
    [SERVE_KIND_WEB_MAP] = "map[ipn.HostPort]*ipn.WebServerConfig",
    [SERVE_KIND_SERVICE_MAP] = "map[tailcfg.ServiceName]*ipn.ServiceConfig",
    [SERVE_KIND_FUNNEL_MAP] = "map[ipn.HostPort]bool",
    [SERVE_KIND_FOREGROUND_MAP] = "map[string]*ipn.ServeConfig",
    [SERVE_KIND_HANDLER_MAP] = "map[string]*ipn.HTTPHandler",
    [SERVE_KIND_CAPS] = "[]peercap.Cap",
    [SERVE_KIND_STRING] = "string",
    [SERVE_KIND_BOOL] = "bool",
    [SERVE_KIND_INTEGER] = "int",
};

struct type_error {
    char pointer[2 * SERVE_JSON_MAX + 1];
    const char *json_kind, *go_type;
    const char *reason;
    char value[4 * SERVE_KEY_MAX + 3];
};

static const struct serve_field *struct_field(enum serve_kind kind, const char *key,
                                              const struct type_error *error)
{
    for (size_t i = 0; i < kinds[kind].count; i++) {
        const char *name = kinds[kind].fields[i].name;
        if (!(error ? strcmp(name, key) : strcasecmp(name, key)))
            return &kinds[kind].fields[i];
    }
    return NULL;
}

/* A missing diagnostic means strict decoding of a previously validated config value. */
static int invalid_type(struct type_error *error, struct serve_view v, enum serve_kind kind,
                        size_t used)
{
    if (!serve_schema_matches(v, kind)) {
        if (error) {
            error->json_kind = json_value_kind(v.json);
            error->go_type = go_types[kind];
        }
        return 1;
    }
    if (serve_schema_null(v) || kind >= SERVE_KIND_STRING)
        return 0;
    size_t pos = 0;
    unsigned index = 0;
    struct serve_view at;
    char key[SERVE_KEY_MAX];
    while ((at.json = json_value_next(v.json, v.len, &pos, key, sizeof key, &at.len))) {
        enum serve_kind inner = kinds[kind].item;
        if (kind <= SERVE_KIND_HANDLER) {
            const struct serve_field *field = struct_field(kind, key, error);
            if (!field) {
                if (!error)
                    return 1;
                continue;
            }
            inner = field->kind;
        } else if (kind == SERVE_KIND_CAPS) {
            if (error)
                fmt(key, sizeof key, "%u", index++);
            inner = SERVE_KIND_STRING;
        }
        size_t next =
            error ? json_value_pointer_append(error->pointer, used, sizeof error->pointer, key) : 0;
        if (kind == SERVE_KIND_TCP_MAP && serve_schema_tcp_port(key, &(uint64_t){0})) {
            if (!error)
                return 1;
            error->json_kind = "string";
            error->go_type = "uint16";
            flag_quote(error->value, sizeof error->value, key);
            error->reason =
                *key && (*key != '0' || !key[1]) && strspn(key, "0123456789") == strlen(key)
                ? "value out of range"
                : "invalid syntax";
            return 1;
        }
        if (invalid_type(error, at, inner, next)) {
            if (error && kind == SERVE_KIND_CAPS)
                error->go_type = "peercap.Cap";
            return 1;
        }
        if (error)
            error->pointer[used] = 0;
    }
    return 0;
}

int serve_schema_check(const char *text, size_t len)
{
    return invalid_type(NULL, (struct serve_view){text, len}, SERVE_KIND_CONFIG, 0) ? -1 : 0;
}

#ifndef UTS_OMIT_SERVE
void serve_schema_type_error(struct serve_view root, char *out, size_t cap)
{
    struct type_error error = {0};
    if (!invalid_type(&error, root, SERVE_KIND_CONFIG, 0)) {
        fmt_copy(out, cap, "invalid serve config");
        return;
    }
    size_t n = fmt(out, cap, "json: cannot unmarshal JSON %s%s%s into Go %s", error.json_kind,
                   *error.value ? " " : "", error.value, error.go_type);
    if (*error.pointer && n + sizeof " within " < cap) {
        memcpy(out + n, " within ", sizeof " within " - 1);
        n += sizeof " within " - 1;
        n += flag_quote(out + n, cap - n, error.pointer);
    }
    if (error.reason && n < cap)
        fmt(out + n, cap - n, ": %s", error.reason);
}
#endif

/* Canonicalize the pinned v1.104.7 ServeConfig schema without a heap DOM.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include "serveconfig/serve_schema_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What canonicalizing a value found; serve_config_parse names the failures for callers. */
enum serve_parse {
    SERVE_PARSE_OK = 0,
    SERVE_PARSE_INVALID = -1,
    SERVE_PARSE_OVER_LIMIT = -2
};
static enum serve_parse written(const struct json_w *w)
{
    return w->overflow ? SERVE_PARSE_OVER_LIMIT : SERVE_PARSE_OK;
}
static enum serve_parse emit(struct json_w *w, struct serve_view v, enum serve_kind kind,
                             unsigned depth);

static enum serve_parse scalar(struct json_w *w, struct serve_view v, enum serve_kind kind)
{
    int null = serve_schema_null(v);
    if (kind == SERVE_KIND_STRING) {
        char text[SERVE_STRING_MAX + 1];
        size_t len = 0;
        if (!null && serve_config_string(v, text, &len))
            return SERVE_PARSE_INVALID;
        json_str(w, text, len);
    } else if (kind == SERVE_KIND_BOOL) {
        if (!null && *v.json != 't' && *v.json != 'f')
            return SERVE_PARSE_INVALID;
        json_bool(w, serve_config_true(v));
    } else {
        int64_t n = 0;
        if (!null && json_parse_i64(v.json, v.len, &n))
            return SERVE_PARSE_INVALID;
        json_i64(w, n);
    }
    return written(w);
}
static int omitted(struct serve_view v, enum serve_kind kind)
{
    if (serve_schema_null(v))
        return 1;
    if (kind == SERVE_KIND_BOOL)
        return *v.json == 'f';
    if (kind == SERVE_KIND_INTEGER) {
        int64_t number;
        return !json_parse_i64(v.json, v.len, &number) && !number;
    }
    if (kind == SERVE_KIND_STRING)
        return v.len == 2 && !memcmp(v.json, LIT("\"\""));
    size_t cursor = 0, n;
    return !json_value_item(v.json, v.len, &cursor, &n);
}
static enum serve_parse object(struct json_w *w, struct serve_view v, enum serve_kind kind,
                               unsigned depth)
{
    const struct serve_field *fields = serve_schema_kind(kind)->fields;
    if (serve_schema_null(v)) {
        json_null(w);
        return SERVE_PARSE_OK;
    }
    if (*v.json != '{')
        return SERVE_PARSE_INVALID;
    json_obj(w);
    for (size_t i = 0; i < serve_schema_kind(kind)->count; i++) {
        struct serve_view member = serve_config_member(v, fields[i].name);
        if (!serve_schema_matches(member, fields[i].kind))
            return SERVE_PARSE_INVALID;
        if (kind != SERVE_KIND_WEB && omitted(member, fields[i].kind))
            continue;
        json_key(w, fields[i].name);
        enum serve_parse error = emit(w, member, fields[i].kind, depth);
        if (error)
            return error;
    }
    json_obj_end(w);
    return written(w);
}
static enum serve_parse map_key(enum serve_kind kind, char key[SERVE_KEY_MAX])
{
    if (kind != SERVE_KIND_TCP_MAP)
        return SERVE_PARSE_OK;
    uint64_t port;
    if (serve_schema_tcp_port(key, &port))
        return SERVE_PARSE_INVALID;
    fmt(key, SERVE_KEY_MAX, "%u", (unsigned)port);
    return SERVE_PARSE_OK;
}
static enum serve_parse map(struct json_w *w, struct serve_view v, enum serve_kind kind,
                            unsigned depth)
{
    if (serve_schema_null(v)) {
        json_null(w);
        return SERVE_PARSE_OK;
    }
    if (*v.json != '{')
        return SERVE_PARSE_INVALID;
    char previous[SERVE_KEY_MAX] = "", next[SERVE_KEY_MAX], key[SERVE_KEY_MAX];
    unsigned count = 0;
    json_obj(w);
    for (;;) {
        struct serve_view best = {0};
        size_t cursor = 0;
        struct serve_view at;
        unsigned entries = 0;
        while ((at = serve_config_next(v, &cursor, key)).json) {
            if (++entries > serve_schema_kind(kind)->cap)
                return SERVE_PARSE_OVER_LIMIT;
            if (map_key(kind, key))
                return SERVE_PARSE_INVALID;
            if ((!count || strcmp(key, previous) > 0) && (!best.json || strcmp(key, next) <= 0)) {
                memcpy(next, key, strlen(key) + 1);
                best = at;
            }
        }
        if (!best.json)
            break;
        json_key(w, next);
        enum serve_parse error = emit(w, best, serve_schema_kind(kind)->item,
                                      depth + (kind == SERVE_KIND_FOREGROUND_MAP));
        if (error)
            return error;
        memcpy(previous, next, strlen(next) + 1);
        count++;
    }
    json_obj_end(w);
    return written(w);
}
static enum serve_parse caps(struct json_w *w, struct serve_view v)
{
    if (!v.json || *v.json != '[')
        return SERVE_PARSE_INVALID;
    json_arr(w);
    size_t cursor = 0;
    struct serve_view at;
    unsigned count = 0;
    while ((at = serve_config_next(v, &cursor, NULL)).json) {
        if (++count > SERVE_CAPS_MAX)
            return SERVE_PARSE_OVER_LIMIT;
        enum serve_parse error = scalar(w, at, SERVE_KIND_STRING);
        if (error)
            return error;
    }
    json_arr_end(w);
    return written(w);
}
static enum serve_parse emit(struct json_w *w, struct serve_view v, enum serve_kind kind,
                             unsigned depth)
{
    if (depth > SERVE_DEPTH_MAX)
        return SERVE_PARSE_OVER_LIMIT;
    if (kind >= SERVE_KIND_STRING)
        return scalar(w, v, kind);
    if (kind <= SERVE_KIND_HANDLER)
        return object(w, v, kind, depth);
    if (kind <= SERVE_KIND_HANDLER_MAP)
        return map(w, v, kind, depth);
    return caps(w, v);
}
static int bounded_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    int *limit = ctx;
    *limit = truncated || n > SERVE_STRING_MAX || (t == JSON_KEY && n >= SERVE_KEY_MAX);
    return *limit || (t == JSON_KEY && memchr(s, 0, n));
}
const char *serve_config_parse(struct serve_config *c, const char *text, size_t len)
{
    if (len > SERVE_JSON_MAX)
        return "serve config exceeds limit";
    char scratch[SERVE_STRING_MAX + 1];
    struct json_parser p;
    int limit = 0;
    json_init(&p, scratch, sizeof scratch, bounded_token, &limit);
    if (json_feed(&p, (const uint8_t *)text, len) < 0 || json_feed(&p, NULL, 0) != JSON_DONE)
        return limit ? "serve config exceeds limit" : "invalid serve config";
    while (len && ascii_is_json_space((unsigned char)*text)) {
        text++;
        len--;
    }
    char canonical[SERVE_JSON_MAX];
    struct json_w w;
    json_w_init(&w, canonical, sizeof canonical);
    if (len && *text == 'n') {
        json_obj(&w);
        json_obj_end(&w);
    } else {
        enum serve_parse error = object(&w, (struct serve_view){text, len}, SERVE_KIND_CONFIG, 0);
        if (error)
            return error == SERVE_PARSE_OVER_LIMIT ? "serve config exceeds limit"
                                                   : "invalid serve config";
    }
    memcpy(c->json, canonical, w.len);
    c->len = w.len;
    return NULL;
}

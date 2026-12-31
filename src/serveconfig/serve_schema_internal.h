/* ServeConfig JSON schema shared by the declarative decoder and Serve codec. */
#ifndef SUBSCALE_SERVE_SCHEMA_INTERNAL_H
#define SUBSCALE_SERVE_SCHEMA_INTERNAL_H
#include "base/parse.h"
#include "proto/json.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

/* Objects, then maps, then SERVE_KIND_CAPS, then scalars: emit dispatches on these ranges. */
enum serve_kind {
    SERVE_KIND_CONFIG,
    SERVE_KIND_SERVICE,
    SERVE_KIND_TCP,
    SERVE_KIND_WEB,
    SERVE_KIND_HANDLER,
    SERVE_KIND_TCP_MAP,
    SERVE_KIND_WEB_MAP,
    SERVE_KIND_SERVICE_MAP,
    SERVE_KIND_FUNNEL_MAP,
    SERVE_KIND_FOREGROUND_MAP,
    SERVE_KIND_HANDLER_MAP,
    SERVE_KIND_CAPS,
    SERVE_KIND_STRING,
    SERVE_KIND_BOOL,
    SERVE_KIND_INTEGER
};
_Static_assert(SERVE_KIND_CONFIG == 0 && SERVE_KIND_HANDLER + 1 == SERVE_KIND_TCP_MAP &&
                   SERVE_KIND_HANDLER_MAP + 1 == SERVE_KIND_CAPS &&
                   SERVE_KIND_CAPS + 1 == SERVE_KIND_STRING &&
                   SERVE_KIND_INTEGER == SERVE_KIND_STRING + 2,
               "a new kind joins its range, and emit's dispatch with it");
struct serve_field {
    const char *name;
    enum serve_kind kind;
};
struct serve_kind_info {
    const struct serve_field *fields;
    enum serve_kind item;
    uint8_t count, cap;
};
const struct serve_kind_info *serve_schema_kind(enum serve_kind kind);
static inline int serve_schema_null(struct serve_view v)
{
    return !v.json || *v.json == 'n';
}
static inline int serve_schema_matches(struct serve_view v, enum serve_kind kind)
{
    if (serve_schema_null(v))
        return 1;
    if (kind == SERVE_KIND_STRING)
        return *v.json == '"';
    if (kind == SERVE_KIND_BOOL)
        return *v.json == 't' || *v.json == 'f';
    if (kind == SERVE_KIND_INTEGER) {
        int64_t number;
        return !json_parse_i64(v.json, v.len, &number);
    }
    return *v.json == (kind == SERVE_KIND_CAPS ? '[' : '{');
}
static inline int serve_schema_tcp_port(const char *key, uint64_t *port)
{
    return parse_u64(key, strlen(key), 10, port) || *port > 65535;
}

#endif

/* Borrowed JSON values from CLI request and response bodies. A fragment is handed around as
 * a struct cli_json_view, by value. */
#ifndef SUBSCALE_CLI_JSON_H
#define SUBSCALE_CLI_JSON_H
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>

struct cli_json_view {
    const char *json;
    size_t len;
};

static inline struct cli_json_view cli_json_object(const char *json, size_t len)
{
    return len && json && *json == '{' ? (struct cli_json_view){json, len}
                                       : (struct cli_json_view){0};
}
static inline struct cli_json_view cli_json_get(struct cli_json_view obj, const char *key)
{
    struct cli_json_view v = {0};
    if (obj.json)
        v.json = json_value_member(obj.json, obj.len, key, &v.len);
    return v;
}
static inline struct cli_json_view cli_json_next(struct cli_json_view list, size_t *cursor,
                                                 char *key, size_t cap)
{
    struct cli_json_view v = {0};
    if (list.len && list.json && (*list.json == '[' || *list.json == '{'))
        v.json = json_value_next(list.json, list.len, cursor, key, cap, &v.len);
    return v;
}
/* The next element of an array, or {0} at its end; cursor starts at 0. */
static inline struct cli_json_view cli_json_item(struct cli_json_view list, size_t *cursor)
{
    return cli_json_next(list, cursor, NULL, 0);
}
/* A member whose value is present and not null, or {0}. */
static inline struct cli_json_view cli_json_present(struct cli_json_view obj, const char *key)
{
    struct cli_json_view v = cli_json_get(obj, key);
    return v.json && !json_value_is_null(v.json, v.len) ? v : (struct cli_json_view){0};
}
/* A member that is an object (open is '{') or an array ('['), or {0}. */
static inline struct cli_json_view cli_json_container(struct cli_json_view obj, const char *key,
                                                      char open)
{
    struct cli_json_view v = cli_json_get(obj, key);
    return v.json && *v.json == open ? v : (struct cli_json_view){0};
}
static inline int cli_json_true(struct cli_json_view v)
{
    return v.json && *v.json == 't';
}
/* The number member key of a JSON object, or 0 when absent or not a uint64. */
uint64_t cli_json_u64(struct cli_json_view obj, const char *key);
/* The string member key of a JSON object, or "" when absent or not a string that fits. */
void cli_json_text(struct cli_json_view obj, const char *key, char *out, size_t cap);
#endif

/* Read members of LocalAPI's JSON replies. */
#include "cli/cli_json.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>

uint64_t cli_json_u64(struct cli_json_view obj, const char *key)
{
    struct cli_json_view v = cli_json_get(obj, key);
    uint64_t number = 0;
    if (v.json)
        (void)json_parse_u64(v.json, v.len, &number);
    return number;
}
void cli_json_text(struct cli_json_view obj, const char *key, char *out, size_t cap)
{
    struct cli_json_view v = cli_json_get(obj, key);
    if (!v.json || json_value_string(v.json, v.len, out, cap))
        out[0] = 0;
}

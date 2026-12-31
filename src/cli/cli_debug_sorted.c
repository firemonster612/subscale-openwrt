/* Responses of the daemon's debug routes, left out with the debug feature (cli_debug.h).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_debug.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_scratch.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <string.h>

static void sorted_value(struct json_w *w, struct cli_json_view value)
{
    struct cli_json_view v;
    size_t cursor = 0;
    if (*value.json == '{') {
        char key[JSON_KEY_MAX];
        const char *after = NULL;
        json_obj(w);
        while (
            !w->overflow &&
            (v.json = json_value_next_key(value.json, value.len, after, key, sizeof key, &v.len))) {
            json_key(w, key);
            sorted_value(w, v);
            after = key;
        }
        json_obj_end(w);
    } else if (*value.json == '[') {
        json_arr(w);
        while (!w->overflow && (v = cli_json_item(value, &cursor)).json)
            sorted_value(w, v);
        json_arr_end(w);
    } else
        json_raw(w, value.json, value.len);
}

int cli_debug_print_sorted(struct lc_response *r, const char *indent)
{
    struct json_w w;
    char *sorted = cli_scratch_take();
    json_w_init(&w, sorted, CLI_SCRATCH_MAX);
    sorted_value(&w, lc_json(r));
    int fits = !w.overflow && w.len < CLI_RESPONSE_MAX;
    if (fits) {
        memcpy(r->body, w.buf, w.len);
        r->len = w.len;
    }
    cli_scratch_give();
    return fits ? cli_debug_print_json(r, indent) : cli_fail("debug JSON exceeds output buffer");
}

int cli_debug_print_statedir(const struct lc_response *r)
{
    char path[1024];
    if (json_value_string(r->body, r->len, path, sizeof path))
        return cli_fail("got unexpected response from debug API");
    if (!*path)
        return cli_fail("no statedir is set");
    fd_printf_stdout("%s\n", path);
    return 0;
}

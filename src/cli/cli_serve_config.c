/* Read and conditionally update ServeConfig through LocalAPI. */
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_serve_internal.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

int cli_serve_load(struct cli_serve *s)
{
    struct lc_response r;
    if (lc_get("/localapi/v0/serve-config", &r))
        return 1;
    serve_config_etag((struct serve_view){r.body, r.len}, s->etag);
    const char *err = serve_config_parse(&s->config, r.body, r.len);
    if (err)
        return cli_fail("invalid serve config: %s", err);
    return 0;
}
int cli_serve_save(const struct cli_serve *s)
{
    const struct http1_header if_match = {"If-Match", s->etag};
    const struct lc_request q = {.method = "POST",
                                 .path = "/localapi/v0/serve-config",
                                 .headers = &if_match,
                                 .count = s->etag[0] != 0,
                                 .body = s->config.json,
                                 .length = (int64_t)s->config.len};
    struct lc_sink sink = {0};
    if (!lc_stream(&q, 200, &sink))
        return 0;
    if (sink.status == 412)
        fd_printf(2, "Another client is changing the serve config; please try again.\n");
    /* As local.Client.SetServeConfig wraps every failure. */
    char text[CLI_ERROR_MAX];
    fmt_copy(text, sizeof text, cli_error_text());
    return cli_fail("sending serve config: %s", text);
}
static void replace_at(struct json_w *w, struct serve_view v, const char *const *path,
                       const char *value)
{
    if (!*path) {
        json_raw(w, value, strlen(value));
        return;
    }
    json_obj(w);
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at;
    int found = 0;
    while ((at = serve_config_next(v, &cursor, key)).json) {
        if (strcmp(key, *path) != 0) {
            json_key(w, key);
            json_raw(w, at.json, at.len);
            continue;
        }
        found = 1;
        if (value || path[1]) {
            json_key(w, key);
            replace_at(w, at, path + 1, value);
        }
    }
    if (!found && value) {
        json_key(w, *path);
        replace_at(w, (struct serve_view){0}, path + 1, value);
    }
    json_obj_end(w);
}
int cli_serve_replace(struct serve_config *c, const char *const *path, const char *value)
{
    char text[SERVE_JSON_MAX];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    replace_at(&w, serve_config_view(c), path, value);
    if (w.overflow)
        return cli_fail("serve config exceeds %u bytes", SERVE_JSON_MAX);
    const char *err = serve_config_parse(c, text, w.len);
    return err ? cli_fail("%s", err) : 0;
}
int cli_serve_reset(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_usage(0, NULL);
    struct cli_serve s = {.config = {.len = 2, .json = "{}"}};
    return cli_serve_save(&s);
}

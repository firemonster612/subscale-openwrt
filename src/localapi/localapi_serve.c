/* ServeConfig GET/POST, optimistic concurrency and privileged target checks. */
#include "base/fmt.h"
#include "base/lit.h"
#include "ipn/ipn_serve.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_serve_internal.h"
#include "proto/http1.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <string.h>

static struct serve_config localapi_serve_parsed;
void localapi_serve_header(struct localapi_req *r, const char *name, const char *value)
{
    if (!strcmp(name, "if-match")) {
        struct serve_request *s = serve_request_of(r);
        fmt_copy(s->etag, sizeof s->etag, value);
    }
}
static void config_error(struct localapi_req *r, const char *operation, const char *err)
{
    if (!strcmp(err, "serve config exceeds limit")) {
        localapi_reply_error(r, 400, err);
        return;
    }
    char text[640];
    fmt(text, sizeof text, "%s: %s", operation, err);
    localapi_reply_member(r, 500, "error", text);
}
static int targets_socket(struct serve_view v)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX], text[SERVE_STRING_MAX + 1];
    struct serve_view at;
    while ((at = serve_config_next(v, &cursor, key)).json) {
        if ((!strcmp(key, SERVE_FIELD_TCP_FORWARD) || !strcmp(key, SERVE_FIELD_PROXY)) &&
            json_value_string(at.json, at.len, text, sizeof text) >= 0 &&
            !strncmp(text, LIT("unix:")) && localapi_is_socket(text + 5))
            return 1;
        if (*at.json == '{' && targets_socket(at))
            return 1;
    }
    return 0;
}
static void update_config(struct localapi_req *r)
{
    size_t len;
    const char *body = localapi_body(r, &len);
    const char *err = serve_config_parse(&localapi_serve_parsed, body, len);
    if (err) {
        config_error(r, "decoding config", err);
        return;
    }
    struct serve_request *s = serve_request_of(r);
    char error[SERVE_ERROR_MAX];
    err = targets_socket(serve_config_view(&localapi_serve_parsed))
        ? "serving to the tailscaled socket is prohibited for security reasons"
        : ipn_serve_set(&localapi_serve_parsed, s->etag, error);
    if (err && !strcmp(err, "etag mismatch"))
        localapi_reply_error(r, 412, err);
    else if (err)
        config_error(r, "updating config", err);
    else
        localapi_reply_bytes(r, 200, NULL, "", 0);
}
void localapi_serve_config(struct localapi_req *r)
{
    if (!strcmp(localapi_method(r), "GET")) {
        struct serve_view v = ipn_serve_config();
        char etag[65];
        serve_config_etag(v, etag);
        localapi_reply_header(r, 200, (struct http1_header){"Etag", etag}, v.json, v.len);
        return;
    }
    size_t len;
    const char *body = localapi_body(r, &len);
    const char *err = serve_config_parse(&localapi_serve_parsed, body, len);
    if (err) {
        config_error(r, "decoding config", err);
        return;
    }
    if (serve_config_needs_admin(serve_config_view(&localapi_serve_parsed)))
        localapi_serve_authorize(r, update_config);
    else
        update_config(r);
}

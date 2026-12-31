/* ServeConfig views, ETags, privileged targets and foreground filtering. */
#include "serveconfig/serve_config.h"
#include "base/hex.h"
#include "base/parse.h"
#include "crypto/crypto.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct serve_view serve_config_member(struct serve_view v, const char *key)
{
    struct serve_view result = {0};
    if (v.json && *v.json == '{')
        result.json = json_value_member(v.json, v.len, key, &result.len);
    return result;
}
struct serve_view serve_config_next(struct serve_view v, size_t *cursor, char key[SERVE_KEY_MAX])
{
    struct serve_view result = {0};
    if (v.json && (*v.json == '{' || *v.json == '['))
        result.json =
            json_value_next(v.json, v.len, cursor, key, key ? SERVE_KEY_MAX : 0, &result.len);
    return result;
}
struct serve_string_sink {
    char *out;
    size_t len;
};
static int string_token(void *ctx, enum json_tok t, const char *text, size_t len, int truncated)
{
    struct serve_string_sink *sink = ctx;
    if (t != JSON_STR || truncated || len > SERVE_STRING_MAX)
        return 1;
    memmove(sink->out, text, len);
    sink->out[len] = 0;
    sink->len = len;
    return 0;
}
int serve_config_string(struct serve_view v, char out[SERVE_STRING_MAX + 1], size_t *len)
{
    struct json_parser p;
    struct serve_string_sink sink = {out, 0};
    json_init(&p, out, SERVE_STRING_MAX + 1, string_token, &sink);
    if (!v.json || json_feed(&p, (const uint8_t *)v.json, v.len) < 0 ||
        json_feed(&p, NULL, 0) != JSON_DONE)
        return -1;
    *len = sink.len;
    return 0;
}
int serve_config_nonempty(struct serve_view v)
{
    size_t cursor = 0;
    return serve_config_next(v, &cursor, NULL).json != NULL;
}
int serve_config_true(struct serve_view v)
{
    return v.json && *v.json == 't';
}
size_t serve_config_ports(struct serve_view v, uint16_t ports[SERVE_TCP_MAX])
{
    struct serve_view tcp = serve_config_member(v, SERVE_FIELD_TCP);
    size_t cursor = 0, count = 0;
    char key[SERVE_KEY_MAX];
    while (count < SERVE_TCP_MAX && serve_config_next(tcp, &cursor, key).json) {
        uint64_t p;
        if (parse_u64(key, strlen(key), 10, &p) || !p || p > UINT16_MAX)
            continue;
        size_t i = count++;
        while (i && ports[i - 1] > p) {
            ports[i] = ports[i - 1];
            i--;
        }
        ports[i] = (uint16_t)p;
    }
    return count;
}
struct serve_view serve_config_view(const struct serve_config *c)
{
    return c->len ? (struct serve_view){c->json, c->len} : (struct serve_view){"null", 4};
}
void serve_config_etag(struct serve_view v, char out[65])
{
    uint8_t sum[32];
    crypto_sha256(sum, v.json, v.len);
    hex_encode(out, sum, sizeof sum);
}
static int string_prefix(struct serve_view v, const char *prefix)
{
    char text[SERVE_STRING_MAX + 1];
    size_t len;
    return !serve_config_string(v, text, &len) && len && !strncmp(text, prefix, strlen(prefix));
}
int serve_config_needs_admin(struct serve_view v)
{
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at;
    while ((at = serve_config_next(v, &cursor, key)).json) {
        if ((!strcmp(key, SERVE_FIELD_PATH) && string_prefix(at, "")) ||
            ((!strcmp(key, SERVE_FIELD_TCP_FORWARD) || !strcmp(key, SERVE_FIELD_PROXY)) &&
             string_prefix(at, "unix:")))
            return 1;
        if (*at.json == '{' && serve_config_needs_admin(at))
            return 1;
    }
    return 0;
}
int serve_config_funnel(struct serve_view v, const char *target)
{
    size_t cursor = 0;
    struct serve_view at, funnel = serve_config_member(v, SERVE_FIELD_ALLOW_FUNNEL);
    if (target && serve_config_true(serve_config_member(funnel, target)))
        return 1;
    while (!target && (at = serve_config_next(funnel, &cursor, NULL)).json)
        if (serve_config_true(at))
            return 1;
    cursor = 0;
    struct serve_view fg = serve_config_member(v, SERVE_FIELD_FOREGROUND);
    while ((at = serve_config_next(fg, &cursor, NULL)).json)
        if (serve_config_funnel(at, target))
            return 1;
    return 0;
}
int serve_config_sessions(struct serve_config *out, struct serve_view in,
                          int (*keep)(const char *session))
{
    struct json_w w;
    json_w_init(&w, out->json, sizeof out->json);
    if (!in.json || *in.json != '{') {
        json_null(&w);
        out->len = w.len;
        return 0;
    }
    json_obj(&w);
    size_t cursor = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at;
    while ((at = serve_config_next(in, &cursor, key)).json) {
        if (strcmp(key, SERVE_FIELD_FOREGROUND) != 0) {
            json_key(&w, key);
            json_raw(&w, at.json, at.len);
            continue;
        }
        size_t fg_cursor = 0;
        int opened = 0;
        struct serve_view fg;
        while ((fg = serve_config_next(at, &fg_cursor, key)).json) {
            if (!keep(key))
                continue;
            if (!opened) {
                json_key(&w, SERVE_FIELD_FOREGROUND);
                json_obj(&w);
                opened = 1;
            }
            json_key(&w, key);
            json_raw(&w, fg.json, fg.len);
        }
        if (opened)
            json_obj_end(&w);
    }
    json_obj_end(&w);
    out->len = w.len;
    return w.overflow ? -1 : 0;
}

/* The first foreground session's table[key]. */
static struct serve_view foreground(struct serve_view v, const char *table, const char *key)
{
    size_t cursor = 0;
    struct serve_view at, fg = serve_config_member(v, SERVE_FIELD_FOREGROUND);
    while ((at = serve_config_next(fg, &cursor, NULL)).json) {
        struct serve_view entry = serve_config_member(serve_config_member(at, table), key);
        if (entry.json)
            return entry;
    }
    return (struct serve_view){0};
}
struct serve_view serve_config_foreground_tcp(struct serve_view v, const char *port)
{
    return foreground(v, SERVE_FIELD_TCP, port);
}
struct serve_view serve_config_tcp(struct serve_view v, const char *port)
{
    struct serve_view fg = foreground(v, SERVE_FIELD_TCP, port);
    return fg.json ? fg : serve_config_member(serve_config_member(v, SERVE_FIELD_TCP), port);
}
struct serve_view serve_config_web(struct serve_view v, const char *hostport)
{
    struct serve_view fg = foreground(v, SERVE_FIELD_WEB, hostport);
    return fg.json ? fg : serve_config_member(serve_config_member(v, SERVE_FIELD_WEB), hostport);
}

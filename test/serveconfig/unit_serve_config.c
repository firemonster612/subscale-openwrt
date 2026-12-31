/* ServeConfig bounds and update conflicts through its public JSON interface. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include <string.h>

static struct serve_config old, incoming;
static struct serve_view parse(struct serve_config *out, const char *text)
{
    CHECK(!serve_config_parse(out, text, strlen(text)));
    return serve_config_view(out);
}
static void conflict(const char *before, const char *after, const char *want)
{
    struct serve_view a = parse(&old, before), b = parse(&incoming, after);
    char text[SERVE_ERROR_MAX];
    const char *error = serve_config_validate(a, b, text);
    CHECK(error && !strcmp(error, want));
}
static void fails(const char *text, size_t len, const char *want)
{
    const char *error = serve_config_parse(&incoming, text, len);
    CHECK(error && !strcmp(error, want));
}
static void failed_parse_leaves_config_intact(void)
{
    parse(&incoming, "{\"TCP\":{\"80\":{\"HTTP\":true}}}");
    struct serve_config before = incoming;
    const char text[] = "{\"TCP\":{\"443\":{\"HTTPS\":true}},\"Web\":[]}";
    fails(text, sizeof text - 1, "invalid serve config");
    CHECK(incoming.len == before.len && !memcmp(incoming.json, before.json, sizeof before.json));
}
static void bounds(void)
{
    char text[SERVE_JSON_MAX + 1];
    memset(text, ' ', sizeof text);
    fails(text, sizeof text, "serve config exceeds limit");
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    json_obj(&w);
    json_key(&w, "TCP");
    json_obj(&w);
    for (unsigned i = 0; i <= SERVE_TCP_MAX; i++) {
        char key[sizeof "65535"];
        fmt(key, sizeof key, "%u", i + 1);
        json_key(&w, key);
        json_null(&w);
    }
    json_obj_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    fails(text, w.len, "serve config exceeds limit");
    fails("{\"TCP\":[]}", 10, "invalid serve config");
    const char *invalid = "{\"Web\":{\"a:80\":{\"Handlers\":[]}}}";
    fails(invalid, strlen(invalid), "invalid serve config");
    fails("{\"TCP\":{\"x\":null}}", 18, "invalid serve config");
    char value[SERVE_STRING_MAX + 2];
    memset(value, 'a', sizeof value);
    json_w_init(&w, text, sizeof text);
    json_obj(&w);
    json_key(&w, "Web");
    json_obj(&w);
    json_key(&w, "a:80");
    json_obj(&w);
    json_key(&w, "Handlers");
    json_obj(&w);
    json_key(&w, "/");
    json_obj(&w);
    json_key(&w, "Text");
    json_str(&w, value, sizeof value);
    for (int i = 0; i < 5; i++)
        json_obj_end(&w);
    fails(text, w.len, "serve config exceeds limit");
}
/* AllowFunnel matches exact true targets in the background or any foreground session. */
static void funnel(void)
{
    struct serve_view v = parse(&old, "{\"AllowFunnel\":{\"a:443\":false}}");
    CHECK(!serve_config_funnel(v, NULL) && !serve_config_funnel(v, "a:443"));
    v = parse(&old,
              "{\"AllowFunnel\":{\"a:443\":true},\"Foreground\":{\"s\":{\"AllowFunnel\":{"
              "\"a:8443\":true}}}}");
    CHECK(serve_config_funnel(v, NULL) && serve_config_funnel(v, "a:443"));
    CHECK(serve_config_funnel(v, "a:8443") && !serve_config_funnel(v, "a:10000"));
    CHECK(!serve_config_funnel(v, "A:443") && !serve_config_funnel(v, "a:0443"));
}
int main(void)
{
    bounds();
    failed_parse_leaves_config_intact();
    funnel();
    struct serve_view zero = parse(&old, "{\"TCP\":{\"80\":{\"ProxyProtocol\":-0}}}");
    const char *zero_want = "{\"TCP\":{\"80\":{}}}";
    CHECK(zero.len == strlen(zero_want) && !memcmp(zero.json, zero_want, zero.len));
    struct serve_view v = parse(
        &old,
        "{\"Web\":{\"z:443\":{},\"a:80\":{\"Handlers\":{}}},\"TCP\":{\"80\":null,\"443\":{}}}");
    const char *want = "{\"TCP\":{\"443\":{},\"80\":null},\"Web\":{\"a:80\":{\"Handlers\":{}},\"z:"
                       "443\":{\"Handlers\":null}}}";
    CHECK(v.len == strlen(want) && !memcmp(v.json, want, v.len));
    v = parse(&old, "{\"Web\":{\"a:80\":{\"Handlers\":{\"/\":{\"Text\":\"a\\u0000b\"}}}}}");
    CHECK(!serve_config_needs_admin(v));
    v = parse(&old, "{\"Services\":{\"svc:a\":{\"TCP\":{\"80\":{\"TCPForward\":\"unix:/a\"}}}}}");
    CHECK(serve_config_needs_admin(v));
    conflict("null", "{\"Services\":{\"svc:a\":{\"Tun\":true,\"TCP\":{\"80\":{}}}}}",
             "cannot configure TUN mode in combination with TCP or web handlers for svc:a");
    conflict("{\"TCP\":{\"80\":{\"HTTP\":true}}}", "{\"TCP\":{\"80\":{\"HTTPS\":true}}}",
             "want to serve \"https\", but port 80 is already serving \"http\"");
    conflict("{\"TCP\":{\"80\":{}}}",
             "{\"Foreground\":{\"s\":{\"Foreground\":{\"t\":{\"TCP\":{\"80\":{}}}}}}}",
             "listener already exists for port 80");
    conflict("{\"TCP\":{\"80\":{}}}", "{\"Foreground\":{\"s\":{\"TCP\":{\"80\":{}}}}}",
             "listener already exists for port 80");
    conflict("{\"Foreground\":{\"s\":{\"TCP\":{\"80\":{}}}}}", "{\"TCP\":{\"80\":{}}}",
             "foreground listener already exists for port 80");
    conflict("{\"Services\":{\"svc:a\":{\"Tun\":true}}}",
             "{\"Services\":{\"svc:a\":{\"Web\":{\"a:80\":{}}}}}",
             "cannot add TCP or web handlers as TUN mode is enabled for svc:a");
    return 0;
}

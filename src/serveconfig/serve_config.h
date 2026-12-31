/* Bounded ServeConfig JSON views, canonical encoding and update validation. */
#ifndef SUBSCALE_SERVE_CONFIG_H
#define SUBSCALE_SERVE_CONFIG_H
#include <stddef.h>
#include <stdint.h>
enum {
    SERVE_JSON_MAX = 4096,
    SERVE_STRING_MAX = 1024,
    SERVE_KEY_MAX = 256,
    SERVE_TCP_MAX = 128,
    SERVE_WEB_MAX = 8,
    SERVE_HANDLERS_MAX = 32,
    SERVE_FUNNEL_MAX = 8,
    SERVE_FOREGROUND_MAX = 4,
    SERVE_SERVICES_MAX = 8,
    SERVE_CAPS_MAX = 16,
    SERVE_DEPTH_MAX = 4,
    SERVE_ERROR_MAX = 512 /* an update's validation error */
};
/* ServeConfig's member names, as ipn.ServeConfig and its nested types spell them in JSON. */
#define SERVE_FIELD_TCP "TCP"
#define SERVE_FIELD_WEB "Web"
#define SERVE_FIELD_SERVICES "Services"
#define SERVE_FIELD_ALLOW_FUNNEL "AllowFunnel"
#define SERVE_FIELD_FOREGROUND "Foreground"
#define SERVE_FIELD_TUN "Tun"
#define SERVE_FIELD_HTTPS "HTTPS"
#define SERVE_FIELD_HTTP "HTTP"
#define SERVE_FIELD_TCP_FORWARD "TCPForward"
#define SERVE_FIELD_TERMINATE_TLS "TerminateTLS"
#define SERVE_FIELD_PROXY_PROTOCOL "ProxyProtocol"
#define SERVE_FIELD_HANDLERS "Handlers"
#define SERVE_FIELD_PATH "Path"
#define SERVE_FIELD_PROXY "Proxy"
#define SERVE_FIELD_TEXT "Text"
#define SERVE_FIELD_ACCEPT_APP_CAPS "AcceptAppCaps"
#define SERVE_FIELD_REDIRECT "Redirect"
struct serve_config {
    size_t len;
    char json[SERVE_JSON_MAX];
};
/* A borrowed validated JSON value; zero means absent. */
struct serve_view {
    const char *json;
    size_t len;
};
struct serve_view serve_config_member(struct serve_view v, const char *key);
struct serve_view serve_config_next(struct serve_view v, size_t *cursor, char key[SERVE_KEY_MAX]);
int serve_config_string(struct serve_view v, char out[SERVE_STRING_MAX + 1], size_t *len);
int serve_config_nonempty(struct serve_view v);
int serve_config_true(struct serve_view v);
struct serve_view serve_config_view(const struct serve_config *c);
/* Parse into canonical Go json.Marshal order. Returns NULL or an error, leaving c intact on error. */
const char *serve_config_parse(struct serve_config *c, const char *text, size_t len);
/* Type-check already validated JSON from --config, including unknown fields. */
int serve_schema_check(const char *text, size_t len);
/* Report the first bad type in a legacy Serve file. */
void serve_schema_type_error(struct serve_view root, char *out, size_t cap);
void serve_config_etag(struct serve_view v, char out[65]);
/* validateServeConfigUpdate: NULL, or why incoming may not replace old, written into error. */
const char *serve_config_validate(struct serve_view old, struct serve_view incoming,
                                  char error[SERVE_ERROR_MAX]);
int serve_config_needs_admin(struct serve_view v);
/* Whether AllowFunnel enables target ("host:port"), or any entry when target is
 * NULL, in the background config or a foreground session. */
#ifndef UTS_OMIT_SERVE
int serve_config_funnel(struct serve_view v, const char *target);
#else
static inline int serve_config_funnel(struct serve_view v, const char *target)
{
    (void)v;
    (void)target;
    return 0;
}
#endif
/* Foreground handlers take precedence over the background port. */
struct serve_view serve_config_tcp(struct serve_view v, const char *port);
/* Positive TCP keys, sorted numerically. */
size_t serve_config_ports(struct serve_view v, uint16_t ports[SERVE_TCP_MAX]);
struct serve_view serve_config_foreground_tcp(struct serve_view v, const char *port);
/* The Web entry for "host:port", a foreground session's before the background config's. */
struct serve_view serve_config_web(struct serve_view v, const char *hostport);
/* Removes foreground entries failing keep. Input and output must not alias. */
int serve_config_sessions(struct serve_config *out, struct serve_view in,
                          int (*keep)(const char *session));
#endif

/* Per-profile serve configuration and IPN bus session lifetime. */
#ifndef SUBSCALE_IPN_SERVE_H
#define SUBSCALE_IPN_SERVE_H
#include "prefs/ipn_prefs.h"
#include "serveconfig/serve_config.h"

struct netmap;
#ifndef UTS_OMIT_SERVE
struct serve_view ipn_serve_config(void);
/* NULL, or why config was refused; a validation error is written into error. */
const char *ipn_serve_set(const struct serve_config *config, const char *etag,
                          char error[SERVE_ERROR_MAX]);
int ipn_serve_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);
void ipn_serve_hostinfo(struct json_w *w, const struct ipn_prefs *prefs);
void ipn_serve_vip_hash(const struct ipn_prefs *prefs, char out[65]);
void ipn_serve_vip_response(struct json_w *w);
void ipn_serve_session_open(const char *id, void (*close)(void *ctx), void *ctx);
void ipn_serve_session_close(const char *id);
#else
static inline struct serve_view ipn_serve_config(void)
{
    return (struct serve_view){0};
}
static inline void ipn_serve_session_open(const char *id, void (*close)(void *ctx), void *ctx)
{
    (void)id;
    (void)close;
    (void)ctx;
}
static inline void ipn_serve_session_close(const char *id)
{
    (void)id;
}
#endif
#endif

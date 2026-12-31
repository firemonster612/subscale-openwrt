/* Own serve config persistence, ETag updates and foreground session lifetime. */
#include "ipn/ipn_serve.h"
#include "base/fmt.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include "serve/serve.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    SERVE_WATCHERS_MAX = 8
};
struct serve_watcher {
    char id[IPN_SESSION_ID_LEN + 1];
    void (*close)(void *ctx);
    void *ctx;
};
static struct {
    struct serve_config live, candidate;
    char profile[IPN_PROFILE_KEY_MAX];
    struct serve_watcher sessions[SERVE_WATCHERS_MAX];
    char services_hash[65];
    int ingress, wire;
} ipn_serve;
static int session_live(const char *id)
{
    for (unsigned i = 0; i < SERVE_WATCHERS_MAX; i++)
        if (*ipn_serve.sessions[i].id && !strcmp(ipn_serve.sessions[i].id, id))
            return 1;
    return 0;
}
void ipn_serve_session_open(const char *id, void (*close)(void *ctx), void *ctx)
{
    for (unsigned i = 0; i < SERVE_WATCHERS_MAX; i++)
        if (!*ipn_serve.sessions[i].id) {
            fmt_copy(ipn_serve.sessions[i].id, sizeof ipn_serve.sessions[i].id, id);
            ipn_serve.sessions[i].close = close;
            ipn_serve.sessions[i].ctx = ctx;
            return;
        }
}
struct serve_view ipn_serve_config(void)
{
    return serve_config_view(&ipn_serve.live);
}
static void state_key(char key[IPN_PROFILE_KEY_MAX])
{
    fmt(key, IPN_PROFILE_KEY_MAX, "_serve/%s", ipn_current_profile_id());
}
static int is_advertised(const char *name)
{
    const struct ipn_prefs *p = ipn_current_prefs();
    size_t pos = 0;
    char value[SERVE_KEY_MAX];
    while (ipn_prefs_next_string(p, IPF_ADVERTISE_SERVICES, &pos, value, sizeof value) >= 0)
        if (!strcmp(value, name))
            return 1;
    return 0;
}
int ipn_serve_reconfig(const struct netmap *map, const struct ipn_prefs *prefs)
{
    const char *id = ipn_current_profile_id();
    if (!ipn_netmap() || !prefs || !*id) {
        ipn_serve.live.len = 0;
        ipn_serve.profile[0] = 0;
    } else if (strcmp(ipn_serve.profile, id) != 0) {
        fmt_copy(ipn_serve.profile, sizeof ipn_serve.profile, id);
        char key[IPN_PROFILE_KEY_MAX];
        state_key(key);
        size_t len;
        const char *text = ipn_store_get(key, &len);
        ipn_serve.live.len = 0;
        if (text && !serve_config_parse(&ipn_serve.candidate, text, len))
            (void)serve_config_sessions(&ipn_serve.live, serve_config_view(&ipn_serve.candidate),
                                        session_live);
    }
    int next_ingress = serve_config_funnel(ipn_serve_config(), NULL);
    struct serve_view all = serve_config_member(ipn_serve_config(), SERVE_FIELD_ALLOW_FUNNEL);
    int next_wire = !next_ingress && serve_config_nonempty(all);
    size_t cursor = 0;
    struct serve_view fg,
        foreground = serve_config_member(ipn_serve_config(), SERVE_FIELD_FOREGROUND);
    while ((fg = serve_config_next(foreground, &cursor, NULL)).json)
        next_wire |= !next_ingress &&
            serve_config_nonempty(serve_config_member(fg, SERVE_FIELD_ALLOW_FUNNEL));
    int changed = next_ingress != ipn_serve.ingress || next_wire != ipn_serve.wire;
    ipn_serve.ingress = next_ingress;
    ipn_serve.wire = next_wire;
    char hash[65];
    ipn_serve_vip_hash(prefs, hash);
    changed |= strcmp(ipn_serve.services_hash, hash) != 0;
    fmt_copy(ipn_serve.services_hash, sizeof ipn_serve.services_hash, hash);
    serve_apply(map, ipn_serve_config());
    if (serve_vip_apply(map, ipn_serve_config(), is_advertised))
        engine_vip_routes_changed();
    return changed;
}
void ipn_serve_hostinfo(struct json_w *w, const struct ipn_prefs *prefs)
{
    char hash[65];
    ipn_serve_vip_hash(prefs, hash);
    if (*hash)
        json_key_str(w, "ServicesHash", hash);
    if (ipn_serve.ingress)
        json_key_bool(w, "IngressEnabled", 1);
    if (ipn_serve.wire)
        json_key_bool(w, "WireIngress", 1);
}
const char *ipn_serve_set(const struct serve_config *config, const char *etag,
                          char error[SERVE_ERROR_MAX])
{
    struct serve_view incoming = serve_config_view(config);
    if (serve_config_funnel(incoming, NULL) && ipn_current_prefs()->shields_up)
        return "Unable to turn on Funnel while shields-up is enabled";
    const char *locked = ipn_config_lock_error();
    if (locked)
        return locked;
    if (!ipn_netmap())
        return "netMap is nil";
    char previous[65];
    serve_config_etag(ipn_serve_config(), previous);
    if (*etag && strcmp(etag, previous) != 0)
        return "etag mismatch";
    const char *err = serve_config_validate(ipn_serve_config(), incoming, error);
    if (err)
        return err;
    char key[IPN_PROFILE_KEY_MAX];
    state_key(key);
    if (ipn_store_put(key, config->json, config->len))
        return "writing ServeConfig to StateStore: state write failed";
    if (serve_config_sessions(&ipn_serve.candidate, incoming, session_live))
        return "serve config exceeds limit";
    uint8_t closing[SERVE_WATCHERS_MAX] = {0};
    for (unsigned i = 0; i < SERVE_WATCHERS_MAX; i++) {
        const char *id = ipn_serve.sessions[i].id;
        closing[i] = *id &&
            serve_config_member(serve_config_member(ipn_serve_config(), SERVE_FIELD_FOREGROUND), id)
                .json &&
            !serve_config_member(serve_config_member(serve_config_view(&ipn_serve.candidate),
                                                     SERVE_FIELD_FOREGROUND),
                                 id)
                 .json;
    }
    ipn_serve.live = ipn_serve.candidate;
    fmt_copy(ipn_serve.profile, sizeof ipn_serve.profile, ipn_current_profile_id());
    if (ipn_serve_reconfig(ipn_netmap(), ipn_current_prefs()))
        ipn_hostinfo_changed();
    for (unsigned i = 0; i < SERVE_WATCHERS_MAX; i++)
        if (closing[i])
            ipn_serve.sessions[i].close(ipn_serve.sessions[i].ctx);
    return NULL;
}
void ipn_serve_session_close(const char *id)
{
    for (unsigned i = 0; i < SERVE_WATCHERS_MAX; i++)
        if (!strcmp(ipn_serve.sessions[i].id, id))
            ipn_serve.sessions[i].id[0] = 0;
    if (!serve_config_member(serve_config_member(ipn_serve_config(), SERVE_FIELD_FOREGROUND), id)
             .json)
        return;
    struct serve_config update;
    char error[SERVE_ERROR_MAX];
    if (!serve_config_sessions(&update, ipn_serve_config(), session_live))
        (void)ipn_serve_set(&update, "", error);
}

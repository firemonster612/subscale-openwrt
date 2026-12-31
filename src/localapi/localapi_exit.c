/* Suggest exit nodes and toggle the remembered selection through LocalAPI. */
#include "base/flag.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_routecheck.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <string.h>

static void reply_suggestion(struct localapi_req *r)
{
    const char *error;
    const struct nm_node *n = ipn_suggest_exit(&error);
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    if (error)
        json_key_str(&w, "error", error);
    else {
        const struct netmap *m = ipn_netmap();
        json_key_str(&w, "ID", n ? netmap_string(m, n->stable_id) : "");
        json_key_str(&w, "Name", n ? netmap_string(m, n->name) : "");
        size_t len = 0;
        const char *loc = n ? exit_node_location(m, n, &len) : NULL;
        if (loc && *loc == '{') {
            json_key(&w, "Location");
            json_raw(&w, loc, len);
        }
    }
    json_obj_end(&w);
    localapi_reply_json(r, error ? 500 : 200, &w);
}

void localapi_serve_suggest_exit(struct localapi_req *r)
{
    if (strcmp(localapi_method(r), "POST") != 0 || !localapi_routecheck_probe(r, reply_suggestion))
        reply_suggestion(r);
}

void localapi_serve_set_exit_enabled(struct localapi_req *r)
{
    char value[LOCALAPI_QUERY_MAX];
    const char *v = localapi_query(r, "enabled", value);
    int enabled = 0;
    if (!v || flag_parse_bool(v, &enabled)) {
        localapi_reply_error(r, 400, "invalid 'enabled' parameter");
        return;
    }
    /* The reference strips the keys from the prefs it edits but returns them unstripped
     * when they were already as asked (local.go:5266-5274, 5620-5636). */
    int changed = !enabled != !*ipn_current_prefs()->exit_node_id;
    const char *error = ipn_set_exit_enabled(enabled);
    if (error) {
        localapi_reply_error(r, 500, error);
        return;
    }
    struct json_w w;
    localapi_json_init(&w);
    ipn_prefs_write(&w, ipn_current_prefs(), changed ? IPN_PREFS_SANITIZED : IPN_PREFS_RAW, NULL);
    localapi_reply_json_indented(r, 200, &w);
}

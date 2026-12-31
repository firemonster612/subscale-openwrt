/* LocalAPI metrics export and bounded uploads. */
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <string.h>

LOCALAPI_STATE(metrics_cursor, struct metrics_client_cursor);

static size_t metrics_piece(struct localapi_req *r, char *out, size_t cap)
{
    if (cap > LOCALAPI_CHUNKING_SIZE)
        cap = LOCALAPI_CHUNKING_SIZE;
    size_t n = metrics_client_piece(out, cap, metrics_cursor(r));
    return n == cap ? LOCALAPI_STREAM_FULL : n;
}
void localapi_serve_metrics(struct localapi_req *r)
{
    localapi_stream_begin(r, metrics_piece, "text/plain");
}
static void route_counts(struct metrics_status *status)
{
    const struct ipn_prefs *prefs = ipn_current_prefs();
    size_t cursor = 0;
    struct netprefix prefix;
    while (ipn_prefs_next_route(prefs, &cursor, &prefix))
        if (prefix.bits)
            status->advertised++;
    const struct netmap *map = ipn_netmap();
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    for (const struct nm_prefix *p = self ? netmap_first(map, self->allowed_ips) : NULL; p;
         p = netmap_next(map, p)) {
        if (!p->prefix.bits)
            continue;
        int address = 0;
        for (const struct nm_prefix *a = netmap_first(map, self->addresses); a;
             a = netmap_next(map, a))
            address |= !memcmp(&a->prefix, &p->prefix, sizeof p->prefix);
        status->approved += !address;
    }
}
void localapi_serve_usermetrics(struct localapi_req *r)
{
    metric_inc(LOCALAPI_USER);
    struct json_w scratch;
    localapi_json_init(&scratch);
    struct metrics_status status = {.home = magic_preferred_derp(),
                                    .warnings = (unsigned)ipn_health_lines(NULL, 0)};
    route_counts(&status);
    size_t n = metrics_user(scratch.buf, scratch.cap, &status);
    if (n >= scratch.cap)
        localapi_reply_error(r, 500, "response too large");
    else
        localapi_reply_bytes(r, 200, "text/plain;version=0.0.4;charset=utf-8", scratch.buf, n);
}
void localapi_serve_upload_metrics(struct localapi_req *r)
{
    size_t n;
    const char *body = localapi_body(r, &n);
    char error[256];
    const char *err = metrics_upload(body, n, error);
    if (err)
        localapi_reply_error(r, 400, err);
    else
        localapi_reply_bytes(r, 200, "application/json", "{}\n", 3);
}

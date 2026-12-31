/* DERP maps use the common pull stream: only one region is ever buffered. */
#include "base/fmt.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct derp_progress {
    int64_t region;
    uint8_t phase, any;
};
LOCALAPI_STATE(derp_progress_of, struct derp_progress);

static const struct nm_region *next_region(const struct netmap *m, const struct nm_derp *derp,
                                           const struct derp_progress *s)
{
    const struct nm_region *best = NULL;
    char after[24], key[24], best_key[24] = "";
    fmt(after, sizeof after, "%lld", (long long)s->region);
    for (const struct nm_region *r = netmap_first(m, derp->regions); r; r = netmap_next(m, r)) {
        fmt(key, sizeof key, "%lld", (long long)r->map_id);
        if ((!s->any || strcmp(key, after) > 0) && (!best || strcmp(key, best_key) < 0)) {
            best = r;
            fmt_copy(best_key, sizeof best_key, key);
        }
    }
    return best;
}

/* Reopen the outer object around one region, then indent it under Regions. */
static size_t region_piece(char *out, size_t cap, const struct json_w *w, int comma)
{
    size_t n = w->overflow ? (size_t)-1 : json_indent(out, cap, w->buf, w->len, "\t");
    if (n == (size_t)-1 || n < 4)
        return LOCALAPI_STREAM_FULL;
    n -= 4;
    memmove(out, out + 2, n);
    size_t lines = 1;
    for (size_t i = 0; i < n; i++)
        lines += out[i] == '\n';
    size_t prefix = comma ? 2 : 1;
    if (n + lines + prefix > cap)
        return LOCALAPI_STREAM_FULL;
    size_t end = n + lines;
    for (size_t i = n; i;) {
        out[--end] = out[--i];
        if (!i || out[i - 1] == '\n')
            out[--end] = '\t';
    }
    memmove(out + prefix, out, n + lines);
    if (comma)
        out[0] = ',';
    out[prefix - 1] = '\n';
    return n + lines + prefix;
}

/* Everything before the first region: the whole map when it has no regions,
 * else its head through the open Regions object. Returns whether it is open. */
static int derp_head(struct json_w *w, const struct netmap *m, const struct nm_derp *d)
{
    if (!d) {
        json_null(w);
        return 0;
    }
    int open = d->regions.first.off || d->regions.nonnil;
    json_obj(w);
    if (d->home_params.len) {
        json_key(w, "HomeParams");
        json_raw(w, netmap_string(m, d->home_params), d->home_params.len);
    }
    json_key(w, "Regions");
    if (open) {
        json_obj(w);
        json_obj_end(w);
    } else {
        json_null(w);
        if (d->omit_default)
            json_key_bool(w, "omitDefaultRegions", 1);
    }
    json_obj_end(w);
    return open;
}

static size_t derp_piece(struct localapi_req *r, char *out, size_t cap)
{
    struct derp_progress *s = derp_progress_of(r);
    if (s->phase == 2)
        return LOCALAPI_STREAM_END;
    const struct netmap *m = ipn_netmap();
    const struct nm_derp *d = m ? netmap_at(m, netmap_state(m)->derp) : NULL;
    struct json_w w;
    localapi_json_init(&w);
    /* Decided once: a map that goes away mid-stream ends the object already open. */
    if (!s->phase) {
        int open = derp_head(&w, m, d);
        size_t n = w.overflow ? (size_t)-1 : json_indent(out, cap, w.buf, w.len, "\t");
        if (n == (size_t)-1 || n < 3 || (!open && n == cap))
            return LOCALAPI_STREAM_FULL;
        if (open) {
            s->phase = 1;
            return n - 3; /* drop the closing "}\n}" of the empty Regions */
        }
        s->phase = 2;
        out[n++] = '\n';
        return n;
    }
    const struct nm_region *region = d ? next_region(m, d, s) : NULL;
    if (!region) {
        size_t n = fmt(out, cap, "%s}%s\n}\n", s->any ? "\n\t" : "",
                       d && d->omit_default ? ",\n\t\"omitDefaultRegions\": true" : "");
        if (n >= cap)
            return LOCALAPI_STREAM_FULL;
        s->phase = 2;
        return n;
    }
    char key[24];
    fmt(key, sizeof key, "%lld", (long long)region->map_id);
    json_obj(&w);
    json_key(&w, key);
    netmap_json_derp_region(&w, m, region);
    json_obj_end(&w);
    size_t n = region_piece(out, cap, &w, s->any);
    if (n != LOCALAPI_STREAM_FULL) {
        s->any = 1;
        s->region = region->map_id;
    }
    return n;
}
void localapi_serve_derpmap(struct localapi_req *r)
{
    if (localapi_reserve_large_reply(r))
        localapi_stream(r, derp_piece);
}

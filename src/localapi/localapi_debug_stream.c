/* debug-packet-filter-rules and -matches: the netmap's packet filter, one rule per step. */
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap_debug.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

/* A reply whose netmap is gone fails, as one whose rules moved does. */
static int write_filter(struct json_w *w, void *cursor)
{
    const struct netmap *m = ipn_netmap();
    if (m)
        return netmap_debug_filter_step(w, m, cursor);
    w->overflow = 1;
    return 0;
}

_Static_assert(sizeof(struct netmap_debug_filter_cursor) <= LOCALAPI_STEP_CURSOR_MAX,
               "the filter cursor fits a stepped reply");
static const struct localapi_steps filter_reply = {.step = write_filter,
                                                   .indent = "\t",
                                                   .type = "application/json",
                                                   .ending = JSON_WINDOW_NEWLINE};

static void serve_filter(struct localapi_req *r, uint8_t matches)
{
    if (!ipn_netmap()) {
        localapi_reply_error(r, 404, "no netmap");
        return;
    }
    struct netmap_debug_filter_cursor c = {.matches = matches};
    localapi_reply_steps(r, &filter_reply, &c, sizeof c);
}

void localapi_serve_debug_filter_rules(struct localapi_req *r)
{
    serve_filter(r, 0);
}

void localapi_serve_debug_filter_matches(struct localapi_req *r)
{
    serve_filter(r, 1);
}

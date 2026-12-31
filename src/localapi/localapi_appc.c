/* Serve the current profile's stored app connector routes over LocalAPI. */
#include "ipn/ipn_appc.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>

/* One step; route info that turned invalid since the request overflows. */
static int route_info(struct json_w *w, void *cursor)
{
    (void)cursor;
    if (ipn_appc_route_info(w))
        w->overflow = 1;
    return 0;
}
static const struct localapi_steps route_info_reply = {
    .step = route_info, .type = "application/json", .ending = JSON_WINDOW_NEWLINE};

void localapi_serve_appc_route_info(struct localapi_req *r)
{
    struct json_window nowhere = {0}; /* keeps nothing: no buffer, no writer */
    struct json_w w;
    json_w_window(&w, &nowhere);
    const char *error = ipn_appc_route_info(&w); /* the error comes before a 200 */
    if (error)
        localapi_reply_member(r, 500, "error", error);
    else
        localapi_reply_steps(r, &route_info_reply, NULL, 0);
}

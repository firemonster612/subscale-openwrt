/* The reference's graph and queue replies when the event bus is absent. */
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"

void localapi_serve_debug_bus_absent(struct localapi_req *r)
{
    localapi_reply_error(r, 412, "event bus not running");
}

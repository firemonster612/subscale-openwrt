/* The reply of a route whose feature this build leaves out, or that needs the Go runtime. */
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"

void localapi_serve_unavailable(struct localapi_req *r)
{
    localapi_reply_error(r, 501, LOCALAPI_UNAVAILABLE);
}

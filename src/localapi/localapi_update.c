/* Self-update LocalAPI acknowledgements and bounded refusal status. */
#include "base/lit.h"
#include "base/version.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include <stdbool.h>
#include <stddef.h>

static bool update_requested;

void localapi_serve_update_install(struct localapi_req *r)
{
    update_requested = true;
    localapi_reply_bytes(r, 202, NULL, "", 0);
}

void localapi_serve_update_progress(struct localapi_req *r)
{
    static const char failed[] = "[{\"status\":\"UpdateInProgress\",\"version\":\"" TS_VERSION_SHORT
                                 "\"},{\"status\":\"UpdateFailed\",\"message\":\"unsupported "
                                 "operation\",\"version\":\"" TS_VERSION_SHORT "\"}]\n";
    const char type[] = "text/plain; charset=utf-8";
    if (update_requested)
        localapi_reply_bytes(r, 200, type, failed, sizeof failed - 1);
    else
        localapi_reply_bytes(r, 200, type, LIT("[]\n"));
}

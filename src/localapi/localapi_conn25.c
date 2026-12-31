/* Serve the active conn25 state over the LocalAPI socket. */
#include "conn25/conn25.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>

static void write_state(struct json_w *w, const void *ctx)
{
    (void)ctx;
    conn25_state(w);
}

void localapi_serve_conn25_state(struct localapi_req *r)
{
    static const struct localapi_document state = {
        .write = write_state, .max = CONN25_STATE_MAX, .ending = JSON_WINDOW_NEWLINE};
    localapi_reply_document(r, &state, NULL);
}

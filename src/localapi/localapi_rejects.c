/* GET debug-rejects, registered by Tailscale's feature/connreject. */
#include "engine/engine.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"

static int write_rejects(struct json_w *w, void *cursor)
{
    return engine_connreject_step(w, cursor);
}
_Static_assert(sizeof(struct engine_connreject_cursor) <= LOCALAPI_STEP_CURSOR_MAX,
               "the rejects cursor fits a stepped reply");
static const struct localapi_steps rejects = {
    .step = write_rejects, .type = "application/json", .ending = JSON_WINDOW_NEWLINE};

void localapi_serve_rejects(struct localapi_req *r)
{
    struct engine_connreject_cursor cursor;
    engine_connreject_start(&cursor);
    localapi_reply_steps(r, &rejects, &cursor, sizeof cursor);
}

/* LocalAPI logtap: live log entries for `tailscale debug daemon-logs`, as the reference's
 * serveLogTap. Each listener is one logtail watch; at most LOGTAIL_WATCH_MAX at once. An
 * entry that does not fit behind what a slow client has not read yet is dropped, as the
 * reference drops what its 16-entry channel cannot take, so a listener that stops reading
 * costs its connection's output buffer and nothing more.
 * After ipn/localapi, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "logtail/logtail.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Whether the connected line has been sent. */
struct logtap_slot {
    struct localapi_req *request;
    char out[LOGTAIL_ENTRY_MAX + LOCALAPI_HEAD_MAX];
};
static struct logtap_slot logtap_slots[LOGTAIL_WATCH_MAX];

struct logtap_state {
    struct logtap_slot *slot;
    uint8_t sent;
};
LOCALAPI_STATE(logtap_state_of, struct logtap_state);

static size_t connected(struct localapi_req *r, char *out, size_t cap)
{
    static const char line[] = "{\"text\":\"[logtap connected]\\n\"}\n";
    uint8_t *sent = &logtap_state_of(r)->sent;
    if (*sent)
        return LOCALAPI_STREAM_WAIT;
    if (cap < sizeof line - 1)
        return LOCALAPI_STREAM_FULL;
    memcpy(out, line, sizeof line - 1);
    *sent = 1;
    return sizeof line - 1;
}
static void entry(void *ctx, const char *s, size_t n)
{
    (void)localapi_stream_offer(ctx, s, n);
}
static void detach(void *ctx)
{
    logtail_unwatch(ctx);
    logtap_state_of(ctx)->slot->request = NULL;
}
void localapi_serve_logtap(struct localapi_req *r)
{
    struct logtap_slot *slot = NULL;
    for (size_t i = 0; i < LOGTAIL_WATCH_MAX && !slot; i++)
        if (!logtap_slots[i].request)
            slot = &logtap_slots[i];
    if (!slot || logtail_watch(entry, r)) {
        localapi_reply_error(r, 503, "too many log listeners");
        return;
    }
    slot->request = r;
    logtap_state_of(r)->slot = slot;
    localapi_logtap_buffer(r, slot->out, sizeof slot->out);
    localapi_defer(r, detach);
    localapi_stream_begin(r, connected, "text/plain; charset=utf-8");
}

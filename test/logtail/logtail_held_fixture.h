/* Stands in for logtail's uploader and log ID file in tests linked without
 * logtail_upload.o and logtail_id.o: the IDs are zeros, and each upload is held until
 * logtail_held_release passes its entries' texts to the test and completes it. */
#ifndef SUBSCALE_TEST_LOGTAIL_HELD_FIXTURE_H
#define SUBSCALE_TEST_LOGTAIL_HELD_FIXTURE_H
#include "../support/check.h"
#include "base/log.h"
#include "logtail/logtail.h"
#include "logtail/logtail_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>

static struct logtail_body *logtail_held;
static logtail_done_fn *logtail_held_done;

void logtail_id_load(struct logtail_id *id, char *note, size_t cap)
{
    (void)cap;
    memset(id->private_hex, '0', sizeof id->private_hex - 1);
    *note = 0;
}

int logtail_upload_start(const struct logtail_url *u, struct logtail_body *b, logtail_done_fn *done)
{
    (void)u;
    CHECK(!logtail_held);
    logtail_held = b;
    logtail_held_done = done;
    return 0;
}

#ifndef UTS_OMIT_NETLOG
int logtail_audit_post(const char *path, uint8_t *data, size_t *len, size_t *orig_len,
                       logtail_audit_done_fn *done)
{
    (void)path;
    (void)data;
    (void)len;
    (void)orig_len;
    (void)done;
    CHECK(0);
    return -1;
}

void logtail_audit_cancel(void)
{
    CHECK(0);
}
#endif

/* Passes the held upload's entry texts to line in order, then completes it with 200.
 * Returns 0 when no upload was held. */
static int logtail_held_release(void (*line)(const char *text))
{
    const struct logtail_body *b = logtail_held;
    if (!b)
        return 0;
    const char *body = (const char *)b->data;
    size_t cursor = 0, n;
    CHECK(json_valid(body, b->len));
    for (const char *e; (e = json_value_next(body, b->len, &cursor, NULL, 0, &n));) {
        char text[LOG_LINE_MAX];
        size_t len;
        const char *v = json_value_member(e, n, "text", &len);
        if (v && !json_value_string(v, len, text, sizeof text))
            line(text);
    }
    logtail_held = NULL;
    logtail_held_done(200, 0, "");
    return 1;
}
#endif

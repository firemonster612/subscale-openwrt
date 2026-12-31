/* A sorted JSON array streamed one element per piece, for lists too long for one buffer. */
#include "base/fmt.h"
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

struct array_progress {
    char after[LOCALAPI_ARRAY_KEY_MAX]; /* the sort key of the last element sent */
    uint8_t phase;
};
enum {
    ARRAY_NOT_STARTED,
    ARRAY_OPEN,
    ARRAY_CLOSED
};
LOCALAPI_STATE(array_progress_of, struct array_progress);

size_t localapi_array_piece(struct localapi_req *r, char *out, size_t cap,
                            localapi_element_fn *element, const char *empty_text)
{
    struct array_progress *s = array_progress_of(r);
    if (s->phase == ARRAY_CLOSED)
        return LOCALAPI_STREAM_END;
    if (cap < 2)
        return LOCALAPI_STREAM_FULL;
    char key[LOCALAPI_ARRAY_KEY_MAX];
    struct json_w w;
    json_w_init(&w, out + 1, cap - 1);
    int found = element(&w, s->after, key);
    if (found < 0)
        return LOCALAPI_STREAM_FULL;
    if (!found) {
        size_t n = fmt(out, cap, "%s", s->phase == ARRAY_OPEN ? "]\n" : empty_text);
        if (n >= cap)
            return LOCALAPI_STREAM_FULL;
        s->phase = ARRAY_CLOSED;
        return n;
    }
    if (w.overflow)
        return LOCALAPI_STREAM_FULL;
    out[0] = s->phase == ARRAY_OPEN ? ',' : '[';
    fmt_copy(s->after, sizeof s->after, key);
    s->phase = ARRAY_OPEN;
    return w.len + 1;
}

/* JSON replies written in steps straight into the connection's output buffer as the client
 * drains it. */
#include "localapi/localapi_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

LOCALAPI_STATE(steps_progress_of, struct localapi_step_progress);

enum {
    FNV_BASIS = 2166136261u,
    FNV_PRIME = 16777619u
};
static uint32_t fnv(uint32_t hash, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        hash = (hash ^ (uint8_t)s[i]) * FNV_PRIME;
    return hash;
}

/* One run of a step: hashes the bytes already sent, then copies what fits and counts the rest. */
struct step_sink {
    char *out;
    size_t cap, len;
    uint64_t total;
    uint32_t skip, hash;
};

static void sink_write(void *ctx, const char *s, size_t n)
{
    struct step_sink *k = ctx;
    for (size_t i = 0; i < n; i++, k->total++)
        if (k->total < k->skip)
            k->hash = fnv(k->hash, s + i, 1);
        else if (k->len < k->cap)
            k->out[k->len++] = s[i];
}

enum step_result {
    STEP_WHOLE, /* the rest of the step is in out, and s has moved past it */
    STEP_PART,  /* out holds as much of the rest as fits; s is where it was */
    STEP_FAILED /* the step overflowed, or no longer starts with what was sent */
};

static enum step_result sink_result(const struct step_sink *k, uint32_t hash, int overflow)
{
    if (overflow || k->total < k->skip || (k->skip && k->hash != hash))
        return STEP_FAILED;
    return k->total - k->skip > k->len ? STEP_PART : STEP_WHOLE;
}

static enum step_result run_step(struct localapi_step_progress *s, struct step_sink *k)
{
    struct localapi_step_progress next = *s;
    struct json_window window = {.indent = s->how->indent, .write = sink_write, .ctx = k};
    struct json_w w;
    json_w_resume(&w, &window, &s->at);
    int more = s->how->step(&w, next.cursor.bytes);
    if (!more)
        json_window_end(&window, s->how->ending);
    enum step_result result = sink_result(k, s->sent_hash, w.overflow);
    if (result != STEP_WHOLE)
        return result;
    next.sent = next.sent_hash = 0;
    next.done = !more;
    json_w_save(&w, &next.at);
    *s = next;
    return STEP_WHOLE;
}

/* Whole steps while they fit. A step too big for an empty piece goes in parts, one per piece,
 * each from a run of the step that checks what earlier parts sent. */
size_t localapi_steps_piece(struct localapi_step_progress *s, char *out, size_t cap)
{
    size_t len = 0;
    while (!s->done && len < cap) {
        struct step_sink k = {
            .out = out + len, .cap = cap - len, .skip = s->sent, .hash = FNV_BASIS};
        enum step_result result = run_step(s, &k);
        if (result == STEP_FAILED)
            return len ? len : LOCALAPI_STREAM_FULL;
        if (result == STEP_PART && len)
            break; /* the next piece starts with it */
        if (result == STEP_PART) {
            s->sent += (uint32_t)k.len;
            s->sent_hash = fnv(k.hash, out, k.len);
            return k.len;
        }
        len += k.len;
    }
    if (len)
        return len;
    return s->done ? LOCALAPI_STREAM_END : LOCALAPI_STREAM_FULL;
}
static size_t steps_piece(struct localapi_req *r, char *out, size_t cap)
{
    return localapi_steps_piece(steps_progress_of(r), out, cap);
}
void localapi_steps_init(struct localapi_step_progress *s, const struct localapi_steps *how,
                         const void *cursor, size_t len)
{
    *s = (struct localapi_step_progress){.how = how};
    if (len)
        memcpy(s->cursor.bytes, cursor, len);
}

void localapi_reply_steps(struct localapi_req *r, const struct localapi_steps *how,
                          const void *cursor, size_t len)
{
    localapi_steps_init(steps_progress_of(r), how, cursor, len);
    localapi_stream_begin(r, steps_piece, how->type);
}

/* An array element is written with a fresh JSON writer. Only the array's phase and
 * the partial element's offset and hash need to survive a pull. */
enum {
    ARRAY_STARTED = 1u << 30,
    ARRAY_DONE = 1u << 31,
    ARRAY_SENT = ARRAY_STARTED - 1
};
struct array_steps_progress {
    uint32_t position, hash;
    union {
        unsigned char bytes[LOCALAPI_ARRAY_CURSOR_MAX];
        int64_t align;
    } cursor;
};
LOCALAPI_STATE(array_steps_of, struct array_steps_progress);

static int array_step(struct step_sink *k, localapi_step_fn *element,
                      struct array_steps_progress *next, int *overflow)
{
    struct step_sink empty = *k;
    int started = (next->position & ARRAY_STARTED) != 0;
    sink_write(k, started ? "," : "[", 1);
    struct json_w w = {.write = sink_write, .ctx = k};
    int more = element(&w, next->cursor.bytes);
    if (!more) {
        *k = empty;
        sink_write(k, started ? "]\n" : "[]\n", started ? 2 : 3);
    }
    *overflow = w.overflow;
    return more;
}

size_t localapi_array_steps_piece(struct localapi_req *r, char *out, size_t cap,
                                  localapi_step_fn *element)
{
    struct array_steps_progress *s = array_steps_of(r);
    size_t len = 0;
    while (s->position != ARRAY_DONE && len < cap) {
        struct array_steps_progress next = *s;
        struct step_sink k = {.out = out + len,
                              .cap = cap - len,
                              .skip = s->position & ARRAY_SENT,
                              .hash = FNV_BASIS};
        int overflow;
        int more = array_step(&k, element, &next, &overflow);
        enum step_result result = sink_result(&k, s->hash, overflow || k.total > ARRAY_SENT);
        if (result == STEP_FAILED)
            return len ? len : LOCALAPI_STREAM_FULL;
        if (result == STEP_PART && len)
            break;
        if (result == STEP_PART) {
            s->position += (uint32_t)k.len;
            s->hash = fnv(k.hash, out, k.len);
            return k.len;
        }
        next.position = more ? ARRAY_STARTED : ARRAY_DONE;
        *s = next;
        len += k.len;
    }
    if (len)
        return len;
    return s->position == ARRAY_DONE ? LOCALAPI_STREAM_END : LOCALAPI_STREAM_FULL;
}

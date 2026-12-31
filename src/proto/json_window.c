/* Bounded output windows over the shared JSON writer, with optional indentation. */
#include "base/ascii.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static void emit(struct json_window *o, char c)
{
    if (o->write)
        o->write(o->ctx, &c, 1);
    else if (o->total >= o->offset && o->len < o->cap)
        o->buf[o->len++] = c;
    o->total++;
}

typedef void indent_put_fn(struct json_window *o, const char *s, size_t n);

static void put_window(struct json_window *o, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        emit(o, s[i]);
}

static void line(struct json_window *o, size_t len, indent_put_fn *put)
{
    put(o, "\n", 1);
    for (unsigned i = 0; i < o->depth; i++)
        put(o, o->indent, len);
}

/* -1 at a close bracket with nothing open, where it stops. */
static int write_indent(struct json_window *o, const char *s, size_t n, indent_put_fn *put)
{
    size_t indent_len = strlen(o->indent);
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (o->quoted) {
            put(o, &c, 1);
            if (o->escaped)
                o->escaped = 0;
            else if (c == '\\')
                o->escaped = 1;
            else if (c == '"')
                o->quoted = 0;
            continue;
        }
        if (ascii_is_json_space((unsigned char)c))
            continue;
        /* Go keeps empty objects and arrays on one line. */
        if (c == '}' || c == ']') {
            if (!o->depth)
                return -1;
            o->depth--;
            if (o->previous != '{' && o->previous != '[')
                line(o, indent_len, put);
        } else if (o->previous == '{' || o->previous == '[')
            line(o, indent_len, put);
        if (c == ':')
            put(o, ": ", 2);
        else
            put(o, &c, 1);
        if (c == '{' || c == '[')
            o->depth++;
        else if (c == ',')
            line(o, indent_len, put);
        else if (c == '"')
            o->quoted = 1;
        o->previous = (uint8_t)c;
    }
    return 0;
}

static void write_window(void *ctx, const char *s, size_t n)
{
    struct json_window *o = ctx;
    if (o->indent)
        (void)write_indent(o, s, n, put_window);
    else
        put_window(o, s, n);
}

/* Match the bounded writer's whole-span writes, including on overflow. */
static void put_buffer(struct json_window *o, const char *s, size_t n)
{
    if (o->total <= o->cap && n <= o->cap - o->total)
        memcpy(o->buf + o->total, s, n);
    o->total += n;
}

size_t json_indent(char *dst, size_t cap, const char *src, size_t n, const char *indent)
{
    struct json_window o = {.buf = dst, .cap = cap, .indent = indent};
    if (write_indent(&o, src, n, put_buffer))
        return (size_t)-1;
    return o.total <= cap ? o.total : (size_t)-1;
}

void json_w_window(struct json_w *w, struct json_window *output)
{
    json_w_init(w, NULL, 0);
    w->write = write_window;
    w->ctx = output;
}

void json_window_end(struct json_window *output, enum json_window_ending ending)
{
    if (ending == JSON_WINDOW_NEWLINE)
        emit(output, '\n');
}

void json_w_save(const struct json_w *w, struct json_resume *at)
{
    const struct json_window *o = w->ctx;
    memcpy(at->stack, w->stack, sizeof at->stack);
    at->depth = w->depth;
    at->window_depth = (uint8_t)o->depth;
    at->previous = o->previous;
    at->quoted = o->quoted;
    at->escaped = o->escaped;
}

void json_w_resume(struct json_w *w, struct json_window *output, const struct json_resume *at)
{
    json_w_window(w, output);
    memcpy(w->stack, at->stack, sizeof w->stack);
    w->depth = at->depth;
    output->depth = at->window_depth;
    output->previous = at->previous;
    output->quoted = at->quoted;
    output->escaped = at->escaped;
}

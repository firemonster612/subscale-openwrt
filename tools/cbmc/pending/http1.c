/* HTTP/1 heads and bodies from servers and clients that have not authenticated: http1_feed
 * from any parser state (response or request, any status, framing, flags and header count,
 * with up to 8 bytes of a line already held) on one read of at most 16 bytes, then EOF. From
 * any state 16 bytes finish a line and start the next, so every transition runs, including
 * status and request lines, headers, chunk sizes, trailers and bodies. Lines are bounded by
 * the 1 KiB default buffer or a 16-byte caller buffer, which drives the overlong-line paths.
 * cbmc-sources: src/proto/http1.c src/base/parse.c src/base/hex.c
 * cbmc-flags: --unwind 26
 */
#include "proto/http1.h"
#include "../cbmc.h"
#include <string.h>

enum {
    READ_MAX = 16,
    HELD_MAX = 8,
    STATES = 12 /* http1.c's STATUS to FAILED */
};

static const uint8_t *input;
static size_t input_len;

static int header(void *ctx, const char *name, const char *value)
{
    (void)ctx;
    __CPROVER_assert(strlen(name) < HTTP1_LINE_MAX && strlen(value) < HTTP1_LINE_MAX,
                     "fields are NUL-terminated lines");
    return nondet_bool();
}
static int body(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    __CPROVER_assert(CBMC_WITHIN(p, n, input, input_len), "body bytes borrow the input");
    return nondet_bool();
}
static int headers_done(void *ctx)
{
    (void)ctx;
    return nondet_bool();
}
static void status(void *ctx, const char *s)
{
    (void)ctx;
    __CPROVER_assert(strlen(s) < HTTP1_LINE_MAX, "the status is a NUL-terminated line");
}

void harness(void)
{
    static struct http1 p;
    static char line[16];
    __CPROVER_havoc_object(&p);
    __CPROVER_havoc_object(line);
    p.header = header;
    p.body = nondet_bool() ? body : NULL;
    p.ctx = NULL;
    p.target_line = NULL;
    p.target_grow = NULL;
    p.headers_done = nondet_bool() ? headers_done : NULL;
    p.status_line = nondet_bool() ? status : NULL;
    if (nondet_bool()) {
        p.line_buffer = line;
        p.line_cap = sizeof line;
    } else
        p.line_buffer = NULL;
    __CPROVER_assume(p.state < STATES && p.used <= HELD_MAX);
    input = cbmc_input(READ_MAX, &input_len);
    size_t used;
    int rc = http1_feed(&p, input, input_len, &used);
    __CPROVER_assert(used <= input_len, "used counts input bytes");
    if (rc == HTTP1_MORE)
        http1_feed(&p, NULL, 0, &used);
}

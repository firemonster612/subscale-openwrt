/* Verify early request data never runs past the session's early buffer. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_internal.h"
#include <stdint.h>
#include <string.h>

int main(void)
{
    struct serve_h2 h = {0};
    h.io.arena = serve_h2_arena_open();
    CHECK(h.io.arena);
    struct serve_h2_stream s = {.session = &h, .slot = 0};
    static uint8_t data[SERVE_H2_EARLY];
    memset(data, 'A', sizeof data);
    CHECK(!serve_h2_store(&s, data, SERVE_H2_WINDOW));
    /* The early buffer's mapping may end where the arena starts. */
    uintptr_t head;
    memcpy(&head, h.io.arena, sizeof head);
    /* One-byte chunks fill the buffer up to its last byte, then every chunk is refused. */
    while (!serve_h2_store(&s, data, 1))
        CHECK(h.early_used <= SERVE_H2_EARLY);
    CHECK(SERVE_H2_EARLY - h.early_used < 4);
    size_t used = h.early_used;
    CHECK(serve_h2_store(&s, data, 1));
    CHECK(serve_h2_store(&s, data, SERVE_H2_FRAME_MAX));
    CHECK(h.early_used == used);
    uintptr_t after;
    memcpy(&after, h.io.arena, sizeof after);
    CHECK(after == head);
    /* A chunk that fits exactly is kept. */
    CHECK(serve_h2_discard(&s) == used / 4);
    CHECK(!h.early && !h.early_used);
    CHECK(!serve_h2_store(&s, data, SERVE_H2_EARLY - 3));
    CHECK(h.early_used == SERVE_H2_EARLY);
    CHECK(serve_h2_store(&s, data, 1));
    serve_h2_early_free(&h);
    serve_h2_release(s.input, h.io.arena);
    serve_h2_arena_close(h.io.arena);
    return 0;
}

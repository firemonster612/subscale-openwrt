/* Bounded, session-owned storage for libnghttp2 and Serve's HTTP/2 stream buffers. */
#ifndef SUBSCALE_SERVE_H2_ALLOC_H
#define SUBSCALE_SERVE_H2_ALLOC_H
#include <nghttp2/nghttp2.h>
#include <stddef.h>

struct serve_h2_arena;
struct serve_h2_arena *serve_h2_arena_open(void);
void serve_h2_arena_close(struct serve_h2_arena *a);
/* Refuse libnghttp2 any block larger than limit until the next call. */
void serve_h2_arena_limit(struct serve_h2_arena *a, size_t limit);
nghttp2_mem serve_h2_memory(struct serve_h2_arena *a);
void *serve_h2_alloc(size_t n, void *arena);
void serve_h2_release(void *p, void *arena);
#endif

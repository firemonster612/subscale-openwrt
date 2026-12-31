/* Give libnghttp2 a per-session arena that becomes resident only as it uses it. */
#define _GNU_SOURCE
#include "serve/serve_h2_alloc.h"
#include "serve/serve_h2_backend.h"
#include "serve/serve_h2_internal.h"
#include "serve/serve_http_internal.h"
#include <nghttp2/nghttp2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

/* Each front or backend arena holds nghttp2's session and 16 KiB frame buffer; both 4 KiB
 * HPACK tables, at 224 bytes per smallest (33-byte) entry; every stream with nghttp2's state
 * for it; nghttp2's copy of one queued request head; the name and value of one header field
 * being decoded; and the queued ACKs. A session that needs more fails. */
enum {
    SERVE_H2_LIBRARY = 24 * 1024,
    SERVE_H2_STATE = sizeof(struct serve_h2_connection),
    SERVE_H2_TABLES = 2 * 28 * 1024,
    SERVE_H2_PER_STREAM =
        sizeof(struct serve_h2_stream) + sizeof(struct serve_h2_backend) + SERVE_H2_WINDOW + 1024,
    SERVE_H2_HEAD_COPY = SERVE_HEAD_MAX + SERVE_H2_FIELDS * sizeof(nghttp2_nv),
    SERVE_H2_ACK_ITEM = 192,
    SERVE_H2_ARENA = SERVE_H2_STATE + SERVE_H2_LIBRARY + SERVE_H2_TABLES +
        SERVE_H2_STREAMS * SERVE_H2_PER_STREAM + SERVE_H2_HEAD_COPY + 2 * SERVE_H2_DECODE_MAX +
        SERVE_H2_ACKS * SERVE_H2_ACK_ITEM
};
union allocation {
    max_align_t align;
    struct {
        union allocation *next;
        size_t size;
    } used;
};
struct serve_h2_arena {
    union allocation *first;
    size_t limit; /* the largest block libnghttp2 may take now */
    _Alignas(max_align_t) uint8_t bytes[SERVE_H2_ARENA];
};

struct serve_h2_arena *serve_h2_arena_open(void)
{
    struct serve_h2_arena *a = mmap(NULL, sizeof(struct serve_h2_arena), PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a == MAP_FAILED)
        return NULL;
    a->limit = SIZE_MAX;
    return a;
}

void serve_h2_arena_close(struct serve_h2_arena *a)
{
    munmap(a, sizeof *a);
}

void serve_h2_arena_limit(struct serve_h2_arena *a, size_t limit)
{
    a->limit = limit;
}

/* The list holds live allocations in address order. A gap between entries is free. */
void *serve_h2_alloc(size_t n, void *arena)
{
    struct serve_h2_arena *a = arena;
    if (n > sizeof a->bytes - sizeof(union allocation))
        return NULL;
    size_t align = _Alignof(max_align_t);
    n = (n + align - 1) / align * align;
    uint8_t *at = a->bytes;
    union allocation **link = &a->first;
    while (*link && (size_t)((uint8_t *)*link - at) < sizeof(union allocation) + n) {
        at = (uint8_t *)(*link + 1) + (*link)->used.size;
        link = &(*link)->used.next;
    }
    if ((size_t)(a->bytes + sizeof a->bytes - at) < sizeof(union allocation) + n)
        return NULL;
    union allocation *block = (void *)at;
    block->used.next = *link;
    block->used.size = n;
    *link = block;
    return block + 1;
}
void serve_h2_release(void *p, void *arena)
{
    if (!p)
        return;
    struct serve_h2_arena *a = arena;
    union allocation *block = (union allocation *)p - 1;
    union allocation **link = &a->first;
    while (*link != block)
        link = &(*link)->used.next;
    *link = block->used.next;
}
static void *library_alloc(size_t n, void *arena)
{
    struct serve_h2_arena *a = arena;
    return n > a->limit ? NULL : serve_h2_alloc(n, a);
}
static void *zero(size_t count, size_t size, void *arena)
{
    if (count && size > SIZE_MAX / count)
        return NULL;
    size_t n = count * size;
    void *p = library_alloc(n, arena);
    if (p)
        memset(p, 0, n);
    return p;
}
static void *resize(void *p, size_t n, void *arena)
{
    size_t old = p ? ((union allocation *)p - 1)->used.size : 0;
    if (p && old >= n)
        return p;
    void *new = library_alloc(n, arena);
    if (new && p) {
        memcpy(new, p, old);
        serve_h2_release(p, arena);
    }
    return new;
}
nghttp2_mem serve_h2_memory(struct serve_h2_arena *a)
{
    return (nghttp2_mem){a, library_alloc, serve_h2_release, zero, resize};
}

/* Discard whole pages in reusable anonymous storage. */
#ifndef SUBSCALE_PAGES_H
#define SUBSCALE_PAGES_H
#include "base/loop.h"
#include <stddef.h>
#include <stdint.h>

enum {
    /* Linux's smallest page size. On a kernel with larger pages, pages_discard releases only
     * the whole pages inside a range, which for a 64 KiB buffer can be none. */
    PAGES_MIN_SIZE = 4096,
    PAGES_DISCARD_IDLE_MS = 10000
};

/* The whole pages inside a range: [start, end), with start == end when there are none. */
struct pages_span {
    uint8_t *start, *end;
};
struct pages_span pages_interior(void *memory, size_t len);
/* Discard only pages wholly inside the range. Discarded bytes read as zero.
 * Returns 0 (including an empty interior) or -1 with errno. */
int pages_discard(void *memory, size_t len);

/* A buffer whose pages go back to Linux PAGES_DISCARD_IDLE_MS after its last use, unless
 * busy reports that it still holds something to read. The owner sets memory, len and busy. */
struct pages_idle {
    void *memory;
    size_t len;
    int (*busy)(void);
    uint64_t used; /* loop_now at the last touch */
    struct loop_timer timer;
};
/* Note a use; arms the timer only when it is not running. */
void pages_idle_touch(struct pages_idle *idle);
/* The owner closed: discard the pages now if they were used, and stop the timer. */
void pages_idle_stop(struct pages_idle *idle);
#endif

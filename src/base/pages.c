/* Return complete pages of unused anonymous storage to Linux. */
#define _GNU_SOURCE
#include "base/pages.h"
#include "base/loop.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

struct pages_span pages_interior(void *memory, size_t len)
{
    /* Linux always reports its page size. */
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    uintptr_t first = (uintptr_t)memory, last = first + len;
    uintptr_t start = (first + page - 1) / page * page, end = last / page * page;
    if (start >= end)
        return (struct pages_span){memory, memory};
    return (struct pages_span){(uint8_t *)start, (uint8_t *)end};
}
int pages_discard(void *memory, size_t len)
{
    struct pages_span in = pages_interior(memory, len);
    return in.start < in.end ? madvise(in.start, (size_t)(in.end - in.start), MADV_DONTNEED) : 0;
}

static void idle_fire(struct loop_timer *t)
{
    struct pages_idle *idle = container_of(t, struct pages_idle, timer);
    uint64_t now = loop_now();
    if (idle->busy())
        idle->used = now;
    uint64_t due = idle->used + PAGES_DISCARD_IDLE_MS;
    if (now < due) {
        loop_timer_set(t, due - now);
        return;
    }
    t->when = 0;
    (void)pages_discard(idle->memory, idle->len);
}
void pages_idle_touch(struct pages_idle *idle)
{
    idle->used = loop_now();
    if (idle->timer.when)
        return;
    idle->timer.cb = idle_fire;
    loop_timer_set(&idle->timer, PAGES_DISCARD_IDLE_MS);
}
void pages_idle_stop(struct pages_idle *idle)
{
    if (!idle->timer.when)
        return;
    loop_timer_stop(&idle->timer);
    (void)pages_discard(idle->memory, idle->len);
}

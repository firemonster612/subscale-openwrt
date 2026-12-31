/* Discarding an unaligned range preserves its partial pages, and an idle record discards
 * only after PAGES_DISCARD_IDLE_MS without use or business. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/loop.h"
#include "base/pages.h"
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int busy_now;
static int busy(void)
{
    return busy_now;
}
/* Run the timer as the loop does, unlinked first. */
static void fire(struct pages_idle *idle)
{
    loop_timer_stop(&idle->timer);
    idle->timer.cb(&idle->timer);
}
static void check_idle(unsigned char *page_start, size_t page)
{
    struct pages_idle idle = {.memory = page_start, .len = page, .busy = busy};
    pages_idle_touch(&idle);
    CHECK(idle.timer.when >= loop_now() + PAGES_DISCARD_IDLE_MS - 1);
    fire(&idle); /* used just now */
    CHECK(idle.timer.when && page_start[0] == 0x5a);
    idle.used -= PAGES_DISCARD_IDLE_MS;
    busy_now = 1;
    fire(&idle);
    CHECK(idle.timer.when && page_start[0] == 0x5a);
    busy_now = 0;
    idle.used -= PAGES_DISCARD_IDLE_MS;
    fire(&idle);
    CHECK(!idle.timer.when && page_start[0] == 0);

    page_start[0] = 0x5a;
    pages_idle_touch(&idle);
    pages_idle_stop(&idle);
    CHECK(!idle.timer.when && page_start[0] == 0);
}

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    CHECK(page_size > 2);
    size_t page = (size_t)page_size;
    unsigned char *mem =
        mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    memset(mem, 0x5a, 3 * page);

    struct pages_span in = pages_interior(mem + 1, 3 * page - 2);
    CHECK(in.start == mem + page && in.end == mem + 2 * page);
    in = pages_interior(mem + 1, page);
    CHECK(in.start == in.end);
    CHECK(pages_discard(mem + 1, 1) == 0);
    CHECK(mem[1] == 0x5a);
    CHECK(pages_discard(mem + 1, 3 * page - 2) == 0);
    CHECK(mem[page - 1] == 0x5a);
    CHECK(mem[page] == 0 && mem[2 * page - 1] == 0);
    CHECK(mem[2 * page] == 0x5a);
    check_idle(mem + 2 * page, page);
    CHECK(munmap(mem, 3 * page) == 0);
    return 0;
}

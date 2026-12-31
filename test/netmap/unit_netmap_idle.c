/* Dropping idle anonymous pages must leave live and partially shared pages intact. */
#define _GNU_SOURCE
#include "netmap_fixture.h"
#include <sys/mman.h>
#include <unistd.h>

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    CHECK(page_size > 0);
    size_t page = (size_t)page_size;
    uint8_t *mem = mmap(NULL, 5 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    struct netmap map;
    const char initial[] = "{\"Domain\":\"published\"}";
    netmap_fixture(&map, mem + 8, 4 * page, initial, sizeof initial - 1);
    mem[0] = mem[page] = mem[2 * page] = mem[3 * page] = 1;

    netmap_feed_text(&map, "{\"Domain\":\"unfinished\"");
    netmap_discard_inactive(&map);
    CHECK(mem[page] == 1);
    netmap_abort(&map);

    netmap_feed_text(&map, "{\"KeepAlive\":true,\"PingRequest\":{\"URL\":\"pending\"}}");
    CHECK(netmap_end(&map) == 0);
    netmap_discard_inactive(&map);
    struct netmap_ping ping;
    CHECK(netmap_ping(&map, &ping) && !strcmp(ping.url, "pending") && mem[page] == 1);

    netmap_feed_text(&map, "{\"KeepAlive\":true}");
    CHECK(netmap_end(&map) == 0);
    netmap_discard_inactive(&map);
    CHECK(mem[page] == 0 && mem[0] == 1 && mem[2 * page] == 1 && mem[3 * page] == 1);
    CHECK(!strcmp(netmap_string(&map, netmap_state(&map)->domain), "published"));
    CHECK(!munmap(mem, 5 * page));
    return 0;
}

/* An open control frame postpones page discard until ten seconds after it ends. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "control_fixture.h"
#include <sys/mman.h>
#include <unistd.h>

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    CHECK(page_size > 0);
    size_t page = (size_t)page_size;
    uint8_t *mem = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    CHECK(!loop_init());
    struct control_opts opts = control_test_opts("http://127.0.0.1", "{}");
    opts.netmap_mem = mem;
    opts.netmap_memlen = 4 * page;
    const struct control_cb cb = {.status = control_test_status, .login_keys = control_test_keys};
    CHECK(!control_start(&opts, &cb, NULL));

    control_test_feed_map("{\"Domain\":\"published\"}");
    CHECK(!control_failure() && netmap_state(control_netmap())->domain.len == 9);
    mem[page] = 1;
    loop_drive(9999);
    CHECK(mem[page] == 1);

    uint8_t frame[64];
    size_t len = control_test_map_frame(frame, "{\"KeepAlive\":true}");
    control_map_data(frame, 4);
    loop_drive(10000);
    CHECK(mem[page] == 1);
    control_map_data(frame + 4, len - 4);
    CHECK(!control_failure());
    loop_drive(9999);
    CHECK(mem[page] == 1);
    loop_drive(1);
    CHECK(mem[page] == 0);
    control_shutdown();
    CHECK(!munmap(mem, 4 * page));
    return 0;
}

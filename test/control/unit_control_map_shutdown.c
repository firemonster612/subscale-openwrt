/* After control_shutdown the caller may reuse the netmap memory: the idle discard must not
 * fire, whether a finished frame armed it or shutdown drops a frame still open. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "control_fixture.h"
#include <sys/mman.h>
#include <unistd.h>

enum {
    PAGES = 4
};
static uint8_t *mem;
static size_t len;

static void start(void)
{
    struct control_opts o = control_test_opts("http://127.0.0.1", "{}");
    o.netmap_mem = mem;
    o.netmap_memlen = len;
    CHECK(control_start(&o,
                        &(const struct control_cb){.status = control_test_status,
                                                   .login_keys = control_test_keys},
                        NULL) == 0);
}
/* The caller fills the memory with new data, then waits out the idle delay. */
static void reuse_after_shutdown(void)
{
    control_shutdown();
    memset(mem, 0xa5, len);
    loop_drive(10001);
    for (size_t i = 0; i < len; i++)
        CHECK(mem[i] == 0xa5);
}

int main(void)
{
    len = PAGES * (size_t)sysconf(_SC_PAGESIZE);
    mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    CHECK(!loop_init());

    uint8_t frame[64];
    size_t size = control_test_map_frame(frame, "{\"Domain\":\"published\"}");
    start();
    control_map_data(frame, size);
    CHECK(!control_failure() && netmap_state(control_netmap())->domain.len == 9);
    reuse_after_shutdown();

    start();
    control_map_data(frame, size - 1);
    CHECK(!control_failure());
    reuse_after_shutdown();

    CHECK(!munmap(mem, len));
    return 0;
}

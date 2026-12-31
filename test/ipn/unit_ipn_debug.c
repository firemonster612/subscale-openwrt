/* Component logging follows the file store's cache through a failed disk write. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "magic/magic_debug.h"
#include <stdio.h>
#include <unistd.h>

static uint64_t write_delay_ms;

int __real_fsync(int fd);
int __wrap_fsync(int fd)
{
    test_clock_skip(write_delay_ms);
    return __real_fsync(fd);
}
WRAP_STUB(fsync);

static void disable_with_unwritable_store(void)
{
    char dir[256], path[256], moved[256];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_debug");
    CHECK(fmt(moved, sizeof moved, "%s-moved", dir) < sizeof moved);
    CHECK(!ipn_store_open(path));

    char error[128];
    ipn_debug_component_log("magicsock", 60, error, sizeof error);
    CHECK(!*error && magic_debug_logging());

    CHECK(!rename(dir, moved));
    ipn_debug_component_log("magicsock", 0, error, sizeof error);
    CHECK(!rename(moved, dir));
    CHECK(!*error && !magic_debug_logging());

    CHECK(!ipn_store_put("prefs-write", "new", 3));
    CHECK(!ipn_store_open(path));
    ipn_debug_component_restore();
    CHECK(!magic_debug_logging());
    scratch_remove(dir);
}

static void expires_while_saving(void)
{
    char dir[256], path[256], error[128];
    scratch_unused_file(dir, path, sizeof path, "unit_ipn_debug");
    CHECK(!ipn_store_open(path));

    write_delay_ms = 2000;
    ipn_debug_component_log("magicsock", 1, error, sizeof error);
    write_delay_ms = 0;
    CHECK(!*error && !magic_debug_logging());
    scratch_remove(dir);
}

int main(void)
{
    CHECK(!loop_init());
    disable_with_unwritable_store();
    expires_while_saving();
    return 0;
}

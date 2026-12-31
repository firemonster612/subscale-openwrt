/* Interrupted uploads age out on the event loop's clock. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/loop.h"
#include "taildrop/taildrop.h"

static char state_marker;

static const char *read_state(const char *key, size_t *len)
{
    CHECK_STR(key, "_taildrop-received");
    *len = state_marker != 0;
    return state_marker ? &state_marker : NULL;
}

static int write_state(const char *key, const char *value, size_t len)
{
    CHECK_STR(key, "_taildrop-received");
    CHECK(len == 1 && *value == 1 && !state_marker);
    state_marker = *value;
    return 0;
}

int main(void)
{
    char dir[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "taildrop-cleanup");
    CHECK(!loop_init());
    taildrop_init(dir, "");
    taildrop_set_state(read_state, write_state);
    taildrop_reconfig(7, "a@example.com");

    struct taildrop_upload *upload;
    CHECK(!taildrop_begin(&upload, "sender", "interrupted", 0, -1));
    CHECK(state_marker == 1);
    CHECK(!taildrop_write(upload, (const uint8_t *)"x", 1));
    taildrop_abort(upload);
    loop_drive(1800000);
    CHECK(!taildrop_begin(&upload, "sender", "interrupted", 1, -1));
    CHECK(!taildrop_write(upload, (const uint8_t *)"y", 1));
    taildrop_abort(upload);
    loop_drive(1799000);
    int fd;
    CHECK(taildrop_partial("sender", "interrupted", &fd) == TAILDROP_OK);
    CHECK(!close(fd));
    loop_drive(2000);
    CHECK(taildrop_partial("sender", "interrupted", &fd) == TAILDROP_NOT_FOUND);

    CHECK(!taildrop_begin(&upload, "sender", "cold", 0, -1));
    taildrop_abort(upload);
    taildrop_reconfig(0, "");
    loop_drive(7200000);
    taildrop_reconfig(7, "a@example.com");
    loop_drive(3599000);
    CHECK(taildrop_partial("sender", "cold", &fd) == TAILDROP_OK);
    CHECK(!close(fd));
    CHECK(!taildrop_begin(&upload, "sender", "cold", 0, -1));
    loop_drive(2000);
    CHECK(taildrop_partial("sender", "cold", &fd) == TAILDROP_OK);
    CHECK(!close(fd));
    taildrop_abort(upload);
    loop_drive(3601000);
    CHECK(taildrop_partial("sender", "cold", &fd) == TAILDROP_NOT_FOUND);

    taildrop_reconfig(0, "");
    scratch_remove(dir);
}

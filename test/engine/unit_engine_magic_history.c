/* Switching profiles while paused drops endpoint history for shared peers. */
#define _GNU_SOURCE
#include "../magic/history_fixture.h"
#include "engine/engine.h"

int main(void)
{
    history_start();
    history_patch();
    static const char reset[] = "stopAndReset-resetLocked";
    magic_set_config(NULL, NULL);
    magic_set_config(&history_priv, &history_nm);
    CHECK(history_events(9) == 2 && history_events_of(9, reset) > 0);
    magic_set_config(NULL, NULL);
    engine_reset();
    magic_set_config(&history_priv, &history_nm);
    CHECK(history_events(9) == 1 && history_events_of(9, reset) == 0);
    magic_close();
    return 0;
}

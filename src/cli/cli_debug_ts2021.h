/* Launch the standalone control diagnostic after validating --force-port. */
#ifndef SUBSCALE_CLI_DEBUG_TS2021_H
#define SUBSCALE_CLI_DEBUG_TS2021_H
#include "cli/cli.h"
#include <stdint.h>

#ifndef UTS_OMIT_DEBUG
int cli_debug_ts2021_run(uint16_t port);
#else
static inline int cli_debug_ts2021_run(uint16_t port)
{
    (void)port;
    return cli_fail("feature not included in this build");
}
#endif
#endif

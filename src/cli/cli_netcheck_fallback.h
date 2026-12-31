/* Standalone netcheck measurements when STUN fails. */
#ifndef SUBSCALE_CLI_NETCHECK_FALLBACK_H
#define SUBSCALE_CLI_NETCHECK_FALLBACK_H
#include "magic/netcheck.h"
#include <stdint.h>
struct netcheck_result;
struct netmap;

/* Runs on an idle loop, with the CLI's overall report deadline in monotonic milliseconds.
 * The fallback's result samples borrow storage until the next report. */
void cli_netcheck_fallback(const struct netmap *map, struct netcheck_result *report,
                           uint64_t deadline, magic_check_log *log);
#endif

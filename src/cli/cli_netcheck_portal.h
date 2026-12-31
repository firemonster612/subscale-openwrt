/* Full standalone netcheck's captive portal probe on the report's event loop. */
#ifndef SUBSCALE_CLI_NETCHECK_PORTAL_H
#define SUBSCALE_CLI_NETCHECK_PORTAL_H
#include "base/opt_bool.h"
#include "magic/netcheck.h"
#include <stdint.h>
struct netmap;
#ifndef UTS_OMIT_CAPTIVEPORTAL
void cli_netcheck_portal_arm(const struct netmap *map, uint64_t deadline, uint16_t preferred,
                             magic_check_log *log);
uint8_t cli_netcheck_portal_wait(void);
void cli_netcheck_portal_cancel(void);
#else
static inline void cli_netcheck_portal_arm(const struct netmap *map, uint64_t deadline,
                                           uint16_t preferred, magic_check_log *log)
{
    (void)map;
    (void)deadline;
    (void)preferred;
    (void)log;
}
static inline uint8_t cli_netcheck_portal_wait(void)
{
    return OPT_UNSET;
}
static inline void cli_netcheck_portal_cancel(void)
{
}
#endif
#endif

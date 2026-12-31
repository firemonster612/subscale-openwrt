/* Linux DNS ownership, resolver file updates, and shutdown restoration. */
#ifndef SUBSCALE_DNS_OS_H
#define SUBSCALE_DNS_OS_H
#include "dns/dns.h"

/* Borrow the engine's policy-complete snapshot until the next call. It must
 * remain valid across queued transactions and overwrite recovery, and its arena must keep
 * DNS_OS_BASE_RESERVE bytes free; base resolvers that do not fit are logged and dropped.
 * NULL returns to standalone netmap configuration. Does not apply OS changes itself. */
void dns_os_use_config(const struct dns_config *config);
/* Returns the borrowed active policy snapshot, or NULL when detached. */
const struct dns_config *dns_os_config(void);
/* Queue enabled OS snapshots without blocking the loop, coalescing pending updates.
 * nm remains valid until the next reconfiguration, including overwrite recovery.
 * NULL nm or DNS_ACCEPT_OFF waits for file-based managers to restore their config. */
void dns_os_reconfig(const struct netmap *nm, enum dns_accept accept);
/* Read the DNS manager's base configuration, using resolv.conf in resolved mode.
 * Returns byte length or -1 with errno. */
int dns_os_base(char *out, size_t cap);
/* Detect the manager if needed. Returns 1 for resolved, 0 for other managers, or -1 with errno. */
int dns_os_probe_resolved(void);
/* Call after the main loop exits; dispatches the loop until restore completes. */
void dns_os_close(void);
/* dns.CleanUp, before the daemon starts or for tailscaled --cleanup: restore the OS
 * configuration an earlier daemon left, without the loop. Returns 1 if startup
 * cannot proceed because the selected manager was omitted at build time. */
#ifndef UTS_OMIT_DNS
int dns_os_cleanup(const char *tun);
#else
static inline int dns_os_cleanup(const char *tun)
{
    (void)tun;
    return 0;
}
#endif
#endif

/* systemd-resolved's Linux DNS manager and its system bus watch. */
#ifndef SUBSCALE_DNS_OS_RESOLVED_H
#define SUBSCALE_DNS_OS_RESOLVED_H
#include "dns/dns.h"

#ifndef UTS_OMIT_RESOLVED
void dns_resolved_interface(const char *tun);
int dns_resolved_set(const struct dns_config *config, int restart);
void dns_resolved_close(void);
/* Call reapply when the initial watch is ready, or when resolved comes back. */
void dns_resolved_watch(void (*reapply)(int restarted));
int dns_resolved_waiting(void);
void dns_resolved_unwatch(void);
static inline void dns_resolved_note_upgrade(struct dns_resolver *r, int only)
{
    r->doh_upgrade = !only;
}
#else
static inline void dns_resolved_interface(const char *tun)
{
    (void)tun;
}
static inline int dns_resolved_set(const struct dns_config *config, int restart)
{
    (void)config;
    (void)restart;
    return -1;
}
static inline void dns_resolved_close(void)
{
}
static inline void dns_resolved_watch(void (*reapply)(int restarted))
{
    (void)reapply;
}
static inline int dns_resolved_waiting(void)
{
    return 0;
}
static inline void dns_resolved_unwatch(void)
{
}
static inline void dns_resolved_note_upgrade(struct dns_resolver *r, int only)
{
    (void)r;
    (void)only;
}
#endif
#endif

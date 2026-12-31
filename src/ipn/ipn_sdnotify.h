/* Daemon readiness and status datagrams for systemd. */
#ifndef SUBSCALE_IPN_SDNOTIFY_H
#define SUBSCALE_IPN_SDNOTIFY_H

struct netmap;
#ifndef UTS_OMIT_SDNOTIFY
void ipn_sdnotify_ready(void);
void ipn_sdnotify_status(const char *format, ...) __attribute__((format(printf, 1, 2)));
void ipn_sdnotify_connected(const struct netmap *map);
#else
static inline void ipn_sdnotify_ready(void)
{
}
static inline void ipn_sdnotify_status(const char *format, ...)
{
    (void)format;
}
static inline void ipn_sdnotify_connected(const struct netmap *map)
{
    (void)map;
}
#endif
#endif

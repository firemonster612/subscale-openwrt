/* Event-loop UDP port mapping and protocol availability for netcheck. */
#ifndef SUBSCALE_PORTMAP_H
#define SUBSCALE_PORTMAP_H
#include "base/netaddr.h"
#include <errno.h>
/* The PORTMAP_* protocols, as bits: which to probe and map with, or which answered. */
enum {
    PORTMAP_UPNP = 1,
    PORTMAP_PMP = 2,
    PORTMAP_PCP = 4,
    PORTMAP_ALL = PORTMAP_UPNP | PORTMAP_PMP | PORTMAP_PCP
};
/* What discovery found: the PORTMAP_* protocols whose gateway service answered. */
struct portmap_probe {
    unsigned protocols;
};
struct portmap_diagnostic {
    struct netaddr gateway, self;
    unsigned protocols;
    uint8_t log_http;
    void *ctx;
    void (*log)(void *ctx, const char *text, size_t len);
    void (*ready)(void *ctx, const struct netaddr *gateway, const struct netaddr *self);
    void (*probe)(void *ctx, int error, struct portmap_probe result);
    void (*mapped)(void *ctx, int error, const struct netaddr *external);
};
enum {
    PORTMAP_DIAGNOSTICS = 8 /* one mapper per admitted LocalAPI stream */
};
/* Diagnostic contexts uniquely identify live mappers, including during stop. */
int portmap_diagnostic_start(uint16_t port, const struct portmap_diagnostic *options);
void portmap_diagnostic_stop(void *ctx);
/* Borrowed external address on success, NULL on errno failure. Successful
 * renewals also notify. ENETRESET withdraws a lease during discovery or expiry.
 * ECANCELED acknowledges stop after best-effort delete.
 * Callbacks may stop the mapper. All calls run on the loop's single thread. */
typedef void (*portmap_cb)(int error, const struct netaddr *external);
typedef void (*portmap_probe_cb)(int error, struct portmap_probe result);
#if !defined(UTS_OMIT_PORTMAPPER) || defined(UTS_PORTMAP_IMPLEMENTATION)
/* Call after loop_init. One mapper, EBUSY until stop completes. A zero port
 * probes only, reporting a NULL external address on success. Gateway lookup
 * uses the shared kernel dump; protocol I/O runs on the event loop. */
int portmap_start(uint16_t local_port, portmap_cb cb);
/* Probe alongside the active mapper. One caller at a time; completion may be
 * synchronous and precedes mapping creation. Errors report all protocols false. */
void portmap_probe_start(portmap_probe_cb cb);
/* Valid after the first callback; each service discovery expires ten minutes after its response. */
struct portmap_probe portmap_probe_result(void);
/* The gateway and local address found by the regular mapper, if any. */
int portmap_probe_gateway(struct netaddr *gateway, struct netaddr *self);
/* Idempotent asynchronous close. Keep running the loop until ECANCELED. */
void portmap_stop(void);
/* Recheck the current gateway/source and discard exchanges on the old route. */
void portmap_network_change(void);
/* The tailnet's debug-disable-upnp node attribute: no UPnP discovery or mapping. */
void portmap_set_upnp_disabled(int disabled);
/* Invalidate without deleting on an unavailable network. The next probe resumes discovery. */
void portmap_network_down(void);
#else
/* Without the port mapper (ts_omit_portmapper) src/portmap is not built: a mapper
 * never starts, so there is nothing to probe, stop or invalidate. */
static inline int portmap_start(uint16_t local_port, portmap_cb cb)
{
    (void)local_port;
    (void)cb;
    return ENOTSUP;
}
static inline void portmap_probe_start(portmap_probe_cb cb)
{
    cb(ENOTSUP, (struct portmap_probe){0});
}
static inline int portmap_probe_gateway(struct netaddr *gateway, struct netaddr *self)
{
    (void)gateway;
    (void)self;
    return 0;
}
static inline void portmap_stop(void)
{
}
static inline void portmap_network_change(void)
{
}
static inline void portmap_set_upnp_disabled(int disabled)
{
    (void)disabled;
}
static inline void portmap_network_down(void)
{
}
#endif
#endif

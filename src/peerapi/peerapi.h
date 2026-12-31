/* Bounded PeerAPI HTTP listeners and DNS proxy on the daemon event loop. */
#ifndef SUBSCALE_PEERAPI_H
#define SUBSCALE_PEERAPI_H
#include "base/netaddr.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
struct netmap;
struct conn;
struct conn_listener;

#ifndef UTS_OMIT_DRIVE
struct conn *peerapi_drive_accept(struct conn_listener *listener, const struct netaddr *peer);
#endif

struct peerapi_appc {
    int (*offering)(void);
    void (*observe)(const uint8_t *msg, size_t len);
};

/* Borrow the published map until replacement. NULL closes listeners and work.
 * Returns whether advertised services changed. Call after the router applies IPs. */
int peerapi_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);

#if !defined(UTS_OMIT_DEBUG) && !defined(UTS_OMIT_PEERAPISERVER)
/* Borrow the daemon's original argument vector for /v0/env. */
void peerapi_debug_set_argv(char *const *argv);
#else
static inline void peerapi_debug_set_argv(char *const *argv)
{
    (void)argv;
}
#endif

#ifndef UTS_OMIT_PEERAPISERVER
/* Borrow callbacks for the daemon's lifetime. NULL disables connector integration. */
void peerapi_set_appc(const struct peerapi_appc *appc);
int peerapi_retry_pending(void);
/* Write the URLs of the active local listeners, or null when absent. */
void peerapi_urls(struct json_w *w);
/* Append Hostinfo's Services member, including the DNS protocol version. */
void peerapi_services(struct json_w *w, const struct ipn_prefs *prefs);
/* The listener port of local Tailscale address ip, or 0, as LocalBackend.GetPeerAPIPort. */
uint16_t peerapi_port(const struct netaddr *ip);
#else
static inline void peerapi_set_appc(const struct peerapi_appc *appc)
{
    (void)appc;
}
static inline void peerapi_urls(struct json_w *w)
{
    json_null(w);
}
static inline uint16_t peerapi_port(const struct netaddr *ip)
{
    (void)ip;
    return 0;
}
#endif
#endif

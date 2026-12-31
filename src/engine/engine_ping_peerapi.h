/* The PeerAPI probe behind LocalAPI ping's peerapi type. */
#ifndef SUBSCALE_ENGINE_PING_PEERAPI_H
#define SUBSCALE_ENGINE_PING_PEERAPI_H
#include "base/netaddr.h"
#include "conn/conn.h"
#include <stddef.h>
#include <stdint.h>

#ifndef UTS_OMIT_PEERAPICLIENT
/* engine_ping_peerapi.c: one HEAD / to a peer's PeerAPI, as LocalBackend.pingPeerAPI's
 * round trip. done gets NULL for a 200 or an error text, possibly inline, and never
 * after cancel. */
struct engine_peerapi_probe {
    struct conn conn;
    void (*done)(struct engine_peerapi_probe *p, const char *err);
    char text[128]; /* the request, then the status line */
    size_t len;
    uint8_t active, sent;
};
void engine_peerapi_probe(struct engine_peerapi_probe *p, const struct netaddr *base,
                          void (*done)(struct engine_peerapi_probe *p, const char *err));
void engine_peerapi_probe_cancel(struct engine_peerapi_probe *p);
#else
struct engine_peerapi_probe {
    uint8_t active;
};
static inline void engine_peerapi_probe(struct engine_peerapi_probe *p, const struct netaddr *base,
                                        void (*done)(struct engine_peerapi_probe *p,
                                                     const char *err))
{
    (void)p;
    (void)base;
    (void)done;
}
static inline void engine_peerapi_probe_cancel(struct engine_peerapi_probe *p)
{
    (void)p;
}
#endif
#endif

/* The peer relay server: Tailscale's feature/relayserver and net/udprelay. When the
 * RelayServerPort pref is set it listens on that UDP port, allocates endpoints for
 * pairs of peers that magicsock lets ask, runs each client's bind handshake, and
 * forwards Geneve-framed packets between the two bound clients.
 *
 * Files: relay.c (prefs, sockets, timers), relay_session.c (endpoints, binds,
 * forwarding; no sockets) and relay_addrs.c (candidate addresses: local and STUN).
 * One server per daemon, so the state is a static singleton. */
#ifndef SUBSCALE_RELAY_H
#define SUBSCALE_RELAY_H
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/json_write.h"
struct netmap;

#ifndef UTS_OMIT_RELAYSERVER
/* struct ipn_service rows: start, stop or rebind the server for the prefs and the
 * self node's disable-relay-server attribute; 1 when Hostinfo.PeerRelay changed. */
int relay_reconfig(const struct netmap *map, const struct ipn_prefs *prefs);
void relay_hostinfo(struct json_w *w, const struct ipn_prefs *prefs);
/* An AllocateUDPRelayEndpointRequest that magicsock accepted from a peer with the
 * relay capability, with req->node_key set to that peer's DERP-authenticated node key;
 * the session counts for that node. Fills resp and returns 0, or returns -1 when the
 * server is off or refuses (logged as the reference logs it). */
int relay_allocate(const struct disco_msg *req, struct disco_msg *resp);
/* status.ServerStatus as encoding/json writes it. */
void relay_status(struct json_w *w);
#else
static inline int relay_allocate(const struct disco_msg *req, struct disco_msg *resp)
{
    (void)req;
    (void)resp;
    return -1;
}
#endif
#endif

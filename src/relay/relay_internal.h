/* Calls shared by the relay/ files and their unit test. Times are loop_now()
 * milliseconds. A call that can fail returns 0 or -1: socket calls leave errno set, and an
 * allocation logs why it refused as the reference logs it. */
#ifndef SUBSCALE_RELAY_INTERNAL_H
#define SUBSCALE_RELAY_INTERNAL_H
#include "base/netaddr.h"
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

/* Fixed session table; the reference grows a map up to its 2^24 VNIs. */
#define RELAY_SESSIONS 64
enum {
    /* Candidate addresses in a response: statics first, then discovered ones. A
     * memory bound; clients accept DISCO_MAX_ENDPOINTS. */
    RELAY_ADDRS = IPN_MAX_RELAY_ENDPOINTS,
};
/* udprelay's defaultBindLifetime, defaultSteadyStateLifetime and
 * macSecretRotationInterval. The bind lifetime is also the GC period. */
#define RELAY_BIND_LIFETIME_MS 30000
#define RELAY_STEADY_LIFETIME_MS 300000
#define RELAY_MAC_ROTATION_MS 120000
/* udprelay's macSecret: the BLAKE2s key a challenge is MACed with. */
#define RELAY_MAC_SECRET_SIZE 32

/* relay_session.c: the server's endpoints, without sockets. start makes a fresh
 * disco key and VNI space, stop forgets every endpoint. */
void relay_session_start(void);
void relay_session_stop(void);
int relay_session_running(void);
/* The candidates that allocations return; an empty set means not ready. */
void relay_session_set_addrs(const struct netaddr *addrs, size_t n);
/* AllocateEndpoint for req's client keys, counted for the requesting node req->node_key:
 * fills resp, or returns -1 and logs. At the bound it evicts rather than refuse. */
int relay_session_allocate(const struct disco_msg *req, uint64_t now, struct disco_msg *resp);
/* One datagram in, and where its challenge or forwarded copy goes. */
struct relay_datagram {
    const struct netaddr *from;
    const uint8_t *p;
    size_t n;
    uint64_t now;
    struct netaddr to; /* set with len when relay_session_input returns bytes to send */
    size_t len;
};
/* handlePacket for d: returns the len bytes to send to d->to, or NULL to drop it. A
 * forwarded packet is d->p itself. */
const uint8_t *relay_session_input(struct relay_datagram *d);
/* endpointGC: forget endpoints past their bind or steady-state lifetime. */
void relay_session_gc(uint64_t now);
/* GetSessions as a JSON array of status.ServerSession. */
void relay_session_json(struct json_w *w);

/* relay.c: send from the server's socket for to's family; the bound port per family. */
int relay_send(const struct netaddr *to, const uint8_t *p, size_t n);
uint16_t relay_bound_port(int family);

/* relay_addrs.c: discovery of the dynamic candidates and the static ones from prefs. */
struct netmap;
void relay_addrs_start(void);
void relay_addrs_stop(void);
/* Static endpoints from prefs' RelayServerStaticEndpoints (none when prefs is NULL); map
 * supplies the DERP map, or NULL. */
void relay_addrs_config(const struct netmap *map, const struct ipn_prefs *prefs);
/* A STUN binding response that arrived on the server's socket. */
struct stun_packet;
void relay_addrs_stun(const struct stun_packet *stun);
#endif

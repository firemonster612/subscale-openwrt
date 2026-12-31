/* Fixed portmapper storage and private seams between discovery, SOAP and XML. */
#ifndef SUBSCALE_PORTMAP_INTERNAL_H
#define SUBSCALE_PORTMAP_INTERNAL_H
#define UTS_PORTMAP_IMPLEMENTATION
#include "base/loop.h"
#include "portmap/portmap.h"
#include "portmap/portmap_igd.h"
#include "proto/http1.h"
#include <stdbool.h>
#include <stddef.h>
/* What the mapper is doing: portmap_enter is the only writer, and portmap_successors in
 * portmap.c is the state diagram; portmap.c draws its usual path. */
enum portmap_phase {
    PORTMAP_IDLE,    /* not started, or stopped: cb is NULL */
    PORTMAP_ROUTE,   /* reading the default route */
    PORTMAP_PROBE,   /* discovery probes out, replies arriving */
    PORTMAP_PXP,     /* a NAT-PMP or PCP map request in flight */
    PORTMAP_HTTP,    /* a UPnP description or SOAP exchange in flight */
    PORTMAP_RELEASE, /* deleting a UPnP lease on the old route, then rediscovering */
    PORTMAP_WAIT,    /* until the renewal or retry timer */
    PORTMAP_STOPPING /* stopped: deleting the mapping, then IDLE with ECANCELED */
};
/* Wire constants and timings shared by the protocol files. */
enum {
    PORTMAP_PXP_PORT = 5351,      /* NAT-PMP and PCP server port on the gateway */
    PORTMAP_SSDP_PORT = 1900,     /* UPnP discovery */
    PORTMAP_LEASE_SECONDS = 7200, /* requested by PMP, PCP and UPnP alike, so renewAfter agrees */
    PORTMAP_ATTEMPT_MS = 5000,    /* one mapping attempt, across every protocol it tries */
    PORTMAP_RECEIVE_MS = 250,     /* socket deadline for discovery and PMP/PCP replies */
    PORTMAP_RETRY_MS = 5000 /* next discovery after a failure, or the cap on a renewal retry */
};
enum {
    PORTMAP_METAS = 11 /* SSDP replies kept, after merging repeats */
};
enum {
    PORTMAP_TRACE_META,
    PORTMAP_TRACE_FETCH,
    PORTMAP_TRACE_ROOT,
    PORTMAP_TRACE_SELECT,
    PORTMAP_TRACE_IP,
    PORTMAP_TRACE_ADD
};
/* UPnP's discovery replies, device and HTTP exchange: BSS pages touched only when UPnP
 * traffic needs them, and kept across a restart until rediscovery replaces them. */
struct portmap_upnp {
    struct portmap_meta metas[PORTMAP_METAS];
#ifndef UTS_OMIT_CLIENTMETRICS
    uint8_t previous_metas_sha256[32];
#endif
    struct portmap_device device;
    struct portmap_service lease_service;
    struct http1 http;
    size_t tx_len, tx_sent, body_len;
    char tx[2048];
    _Alignas(8) char body[PORTMAP_XML_MAX + 1];
};
/* The mapping the gateway holds for us, which outlives attempts. hold_lease and clear_lease in
 * portmap.c write it whole; lease_expired clears only live. protocol is one PORTMAP_* bit, 0
 * for none; an expired lease (protocol set, live 0) is renewed or, on stop, still deleted. */
struct portmap_lease {
    struct netaddr external;
    uint8_t protocol, live;
};
/* UPnP's walk over a device's services: the one being asked, and the best so far with its
 * external address. Scores are 1 connected, 2 a private external address, 3 a public one.
 * select_service resets it. */
struct portmap_upnp_pick {
    struct netaddr best_ip;
    uint8_t service, best, score, current_score;
};
struct portmap_state {
    const struct portmap_diagnostic *diagnostic;
    portmap_cb cb;
    portmap_probe_cb probe_cb;
    struct loop_fd io;
    struct loop_timer timer, expiry;
    struct netaddr gateway, self, pending, pmp_ip, route_gateway, route_self;
    struct portmap_lease lease;
    uint64_t discovered, attempt_deadline, first_reply, pmp_seen_at, pcp_seen_at, upnp_seen_at,
        probe_resume_at;
    uint32_t lifetime, epoch, metric;
    uint16_t local_port, proposed;
    /* attempt holds the PORTMAP_* protocol the current attempt maps with; pcp_seen, that a
     * PCP reply arrived in this discovery, whatever its result. */
    uint8_t phase, attempt, connected, action, permanent, pcp_seen;
    /* Beside the phase, as portmap.c's diagram explains; diagnostic_probed: the diagnostic's
     * probe callback has run. */
    uint8_t diagnostic_probed, tracing, stop_pending;
    uint64_t diagnostic_http;
    /* meta indexes the discovery reply whose root is tried next; reuse_device: the attempt
     * first reuses the leased device's services, and a failure starts over at meta 0. */
    uint8_t nonce[12], nmeta, previous_nmeta, meta, reuse_device;
    struct portmap_upnp_pick pick;
    struct portmap_probe probe;
    struct portmap_url root;
    /* Last, so start resets every field above it and leaves UPnP's pages untouched. */
    struct portmap_upnp upnp;
};
_Static_assert(offsetof(struct portmap_state, upnp) + sizeof(struct portmap_upnp) ==
                   sizeof(struct portmap_state),
               "upnp ends the mapper state");
#ifndef UTS_OMIT_DEBUGPORTMAPPER
void portmap_trace_upnp(struct portmap_state *p, unsigned event);
void portmap_trace_discovery(struct portmap_state *p, const struct portmap_meta *m,
                             const uint8_t *b, size_t n);
void portmap_trace_probe(struct portmap_state *p, unsigned protocol, uint32_t epoch);
void portmap_trace_mapping(struct portmap_state *p);
void portmap_trace_stop(struct portmap_state *p);
void portmap_trace_http_request(struct portmap_state *p);
void portmap_trace_http_response(struct portmap_state *p);
#else
static inline void portmap_trace_upnp(struct portmap_state *p, unsigned event)
{
    (void)p;
    (void)event;
}
static inline void portmap_trace_discovery(struct portmap_state *p, const struct portmap_meta *m,
                                           const uint8_t *b, size_t n)
{
    (void)p;
    (void)m;
    (void)b;
    (void)n;
}
static inline void portmap_trace_probe(struct portmap_state *p, unsigned protocol, uint32_t epoch)
{
    (void)p;
    (void)protocol;
    (void)epoch;
}
static inline void portmap_trace_stop(struct portmap_state *p)
{
    (void)p;
}
static inline void portmap_trace_mapping(struct portmap_state *p)
{
    (void)p;
}
static inline void portmap_trace_http_request(struct portmap_state *p)
{
    (void)p;
}
static inline void portmap_trace_http_response(struct portmap_state *p)
{
    (void)p;
}
#endif
int portmap_start_state(struct portmap_state *p, uint16_t port, portmap_cb cb,
                        const struct portmap_diagnostic *diagnostic);
void portmap_stop_state(struct portmap_state *p);
/* Move p to next; aborts on a step the successor table does not allow. */
void portmap_enter(struct portmap_state *p, enum portmap_phase next);
/* Started and not stopping: the mapper still works toward a mapping. */
static inline bool portmap_running(const struct portmap_state *p)
{
    return p->phase != PORTMAP_IDLE && p->phase != PORTMAP_STOPPING;
}
void portmap_discover(struct portmap_state *p);
void portmap_probe_complete(struct portmap_state *p, int error);
/* Complete one attempt; preserves a still-valid mapping on transient failure. */
void portmap_complete(struct portmap_state *p, int error, uint32_t lifetime);
void portmap_withdraw(struct portmap_state *p);
void portmap_close_fd(struct portmap_state *p);
/* Map with what discovery found: NAT-PMP or PCP, else UPnP. */
void portmap_map(struct portmap_state *p);
/* portmap_reply.c: open p's UDP socket from its source address, reading replies on the loop;
 * -1 with errno. */
int portmap_udp_open(struct portmap_state *p);
/* Send to the gateway's port, or to ip (4 bytes) on that port; -1 unless all n went. */
int portmap_send_udp(struct portmap_state *p, uint16_t port, const void *data, size_t n,
                     const uint8_t *ip);
void portmap_route_ready(struct portmap_state *p);
/* The PORTMAP_* protocols this mapper may discover and map with. */
unsigned portmap_protocols(const struct portmap_state *p);
/* Populate the candidate gateway/source. Errors are positive errno values. */
int portmap_route_lookup(struct portmap_state *p);
int portmap_route_changed(const struct portmap_state *p);
/* portmap_ssdp.c: notes that UPnP answered with the M-SEARCH reply b of n bytes, and keeps
 * m, which portmap_ssdp_parse read from it, as a root to try. */
void portmap_ssdp(struct portmap_state *p, const struct portmap_meta *m, const uint8_t *b,
                  size_t n);
#ifndef UTS_OMIT_CLIENTMETRICS
void portmap_ssdp_commit(struct portmap_state *p);
#else
static inline void portmap_ssdp_commit(struct portmap_state *p)
{
    (void)p;
}
#endif
void portmap_upnp(struct portmap_state *p);
void portmap_upnp_fail(struct portmap_state *p);
void portmap_upnp_delete(struct portmap_state *p);
#endif

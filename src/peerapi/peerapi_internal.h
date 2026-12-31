/* Private request state shared by PeerAPI transport, policy and DNS handling. */
#ifndef SUBSCALE_PEERAPI_INTERNAL_H
#define SUBSCALE_PEERAPI_INTERNAL_H
#include "base/feature.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "peerapi/peerapi.h"
#include "peerapi/peerapi_drive.h"
#include "proto/http1.h"
#include "taildrop/taildrop.h"
#include <string.h>

struct taildrop_upload;
struct nm_node;
enum {
    PEERAPI_CONNECTIONS = 8,
    PEERAPI_DRIVE_CONNECTIONS = 3,
    PEERAPI_LISTENERS = 8,
    PEERAPI_REQUEST = 2048,
    /* reply_next may yield before producing its next piece. */
    PEERAPI_REPLY_PAUSE = PEERAPI_REQUEST + 1,
    PEERAPI_COPY_LIMIT = 65535,
    /* Slots one peer may hold: half, so other peers always keep the rest. */
    PEERAPI_PEER_CONNECTIONS = PEERAPI_CONNECTIONS / 2,
    /* Accepted connections waiting unread for a slot, beyond the listen backlog. */
    PEERAPI_WAITING = 8,
    /* From acceptance until the request headers are in. */
    PEERAPI_HEADER_MS = 10000,
    /* An idle limit, not a deadline, on an upload's body and a reply's sending: each
     * piece that moves restarts it. */
    PEERAPI_IDLE_MS = 10000,
    /* An upload body must bring PEERAPI_PUT_WINDOW_BYTES in every PEERAPI_PUT_WINDOW_MS, an
     * average of about 1 KiB/s, or it ends and keeps its partial for a resume. A phone on
     * GPRS still moves 2-5 KiB/s; a trickle that only beats the idle limit does not. */
    PEERAPI_PUT_WINDOW_MS = 60000,
    PEERAPI_PUT_WINDOW_BYTES = 60 << 10
};

enum peerapi_file_stream {
    PEERAPI_STREAM_NONE = 0,
    PEERAPI_STREAM_HASHES = 1,
    PEERAPI_STREAM_LIST_FIRST = 2,
    PEERAPI_STREAM_LIST_NEXT = 3,
    PEERAPI_STREAM_LIST_END = 4
};

struct peerapi_put_state {
    struct taildrop_upload *upload;
    int64_t offset;
    /* The upload's current rate window: when it ends and the body bytes in it so far. */
    uint64_t window_end, window_bytes;
    int file_fd;
    enum peerapi_file_stream file_stream;
};

struct peerapi_dns_state {
    uint8_t message, pretty;
};

struct peerapi_ingress_state {
    char src[64], target[264];
};

struct peerapi_conn {
    struct conn stream;
    struct loop_timer timer;
    struct http1 parser;
    void (*read_body)(struct peerapi_conn *, const uint8_t *, size_t);
    size_t (*reply_next)(struct peerapi_conn *);
#ifndef UTS_OMIT_TAILDROP
    struct peerapi_put_state put;
#endif
    size_t used, sent, length;
    uint8_t *reply_body;
    size_t reply_capacity;
#ifndef UTS_OMIT_DRIVE
    struct peerapi_drive *drive;
#endif
    struct netaddr remote;
    struct peerapi_dns_state dns;
    /* head_done: the request's head has ended, so further fields are trailers. */
    uint8_t active, pending, foreign, host_valid, head, head_done, browser, reply_date;
#ifndef UTS_OMIT_WAKEONLAN
    uint8_t form;
#endif
#ifndef UTS_OMIT_DRIVE
    uint8_t drive_request, drive_status, drive_local;
#endif
    char method[16], path[800];
#ifndef UTS_OMIT_SERVE
    /* Funnel ingress headers; a DNS name and port fit. */
    struct peerapi_ingress_state ingress;
#endif
    union {
        struct {
            union {
                char query[HTTP1_LINE_MAX];
#ifndef UTS_OMIT_TAILDROP
                /* GET /v0/put/ lists the sender's partials here; it reads no query. */
                struct taildrop_partials partials;
#endif
            };
            uint8_t buf[PEERAPI_REQUEST];
        };
#ifndef UTS_OMIT_DRIVE
        /* DAV strips the query. Keep its headers here until authorization. */
        char drive_headers[DRIVE_PROXY_HEAD];
#endif
    };
};
/* A free request slot that peer may take, or NULL at PEERAPI_PEER_CONNECTIONS. */
struct peerapi_conn *peerapi_slot(const struct nm_node *peer);
/* Begin reading a request into slot c; its headers are due by deadline (loop_now ms). */
struct conn *peerapi_start(struct peerapi_conn *c, const struct netaddr *remote, uint64_t deadline);
/* The netmap and prefs peerapi_reconfig last applied; NULL before the first. Borrowed
 * until the next peerapi_reconfig. */
const struct netmap *peerapi_current_map(void);
const struct ipn_prefs *peerapi_current_prefs(void);
#ifndef UTS_OMIT_APPCONNECTORS
int peerapi_appc_offering(void);
void peerapi_appc_observe(const uint8_t *msg, size_t len);
#else
static inline int peerapi_appc_offering(void)
{
    return 0;
}
static inline void peerapi_appc_observe(const uint8_t *msg, size_t len)
{
    (void)msg;
    (void)len;
}
#endif
int peerapi_dns_allowed(const struct peerapi_conn *c);
int peerapi_debug_allowed(const struct peerapi_conn *c);
#ifndef UTS_OMIT_DEBUG
int peerapi_debug_dispatch(struct peerapi_conn *c);
#else
static inline int peerapi_debug_dispatch(struct peerapi_conn *c)
{
    (void)c;
    return 0;
}
#endif
/* Queue a complete reply; body is copied before return. */
void peerapi_reply(struct peerapi_conn *c, unsigned status, const char *type, const void *p,
                   size_t n);
/* A private anonymous mapping of len bytes, built from the mmap call that made it. */
struct peerapi_mapping {
    void *addr;
    size_t len;
};
/* Send the first n bytes of body as a 200 reply of type. The connection takes body and
 * munmaps it on close, also for HEAD or when the reply fails. */
void peerapi_reply_owned(struct peerapi_conn *c, const char *type, struct peerapi_mapping body,
                         size_t n);
size_t peerapi_security_headers(struct http1_header *h, int browser, int nosniff);
void peerapi_error(struct peerapi_conn *c, unsigned status, const char *message);
#define PEERAPI_PUT_PREFIX "/v0/put/"
#define PEERAPI_PUT_PREFIX_LEN (sizeof PEERAPI_PUT_PREFIX - 1)
static inline int peerapi_is_put(const struct peerapi_conn *c)
{
    return memcmp(c->path, PEERAPI_PUT_PREFIX, PEERAPI_PUT_PREFIX_LEN) == 0;
}
int peerapi_check_request(struct peerapi_conn *c);
#ifndef UTS_OMIT_PEERAPISERVER
int peerapi_server_reconfig(const struct netmap *map);
/* netmap_source_node in PeerAPI's map; a source that is no node has its connection closed. */
const struct nm_node *peerapi_peer(const struct netaddr *remote);
/* A stream, CONN_REFUSE for a source that is no node, or NULL with no room at all. */
struct conn *peerapi_accept(struct conn_listener *listener, const struct netaddr *source);
/* Apply fn (conn_pause or conn_resume) to each active listener. */
void peerapi_listeners(void (*fn)(struct conn_listener *l));
/* After a slot frees, move the oldest waiting connection that may take it there. */
void peerapi_admit_next(void);
/* Drop waiting connections from sources that are no node, then pause or resume. */
void peerapi_admit_reconfig(void);
int peerapi_host_valid(const struct peerapi_conn *c, const char *host);
void peerapi_dispatch(struct peerapi_conn *c);
void peerapi_route_header(struct peerapi_conn *c, const char *name, const char *value);
void peerapi_cancel_pending(struct peerapi_conn *c);
#else
static inline int peerapi_server_reconfig(const struct netmap *map)
{
    (void)map;
    return 0;
}
static inline const struct nm_node *peerapi_peer(const struct netaddr *remote)
{
    (void)remote;
    return NULL;
}
static inline void peerapi_admit_next(void)
{
}
static inline void peerapi_admit_reconfig(void)
{
}
static inline int peerapi_host_valid(const struct peerapi_conn *c, const char *host)
{
    (void)c;
    (void)host;
    return 0;
}
static inline void peerapi_dispatch(struct peerapi_conn *c)
{
    (void)c;
}
static inline void peerapi_route_header(struct peerapi_conn *c, const char *name, const char *value)
{
    (void)c;
    (void)name;
    (void)value;
}
static inline void peerapi_cancel_pending(struct peerapi_conn *c)
{
    (void)c;
}
#endif
/* Release the connection and close its stream, if it still owns one. */
void peerapi_close(struct peerapi_conn *c);
/* POST /v0/ingress: hand the stream to serve as a Funnel connection. */
void peerapi_ingress(struct peerapi_conn *c);
#ifndef UTS_OMIT_SERVE
void peerapi_ingress_header(struct peerapi_conn *c, const char *name, const char *value);
#else
static inline void peerapi_ingress_header(struct peerapi_conn *c, const char *name,
                                          const char *value)
{
    (void)c;
    (void)name;
    (void)value;
}
#endif
void peerapi_dns(struct peerapi_conn *c);
void peerapi_dns_header(struct peerapi_conn *c, const char *name, const char *value);
static inline int peerapi_is_wol(const struct peerapi_conn *c)
{
    return UTS_HAS_WAKEONLAN && !strcmp(c->path, "/v0/wol");
}
#ifndef UTS_OMIT_WAKEONLAN
int peerapi_wol_allowed(const struct peerapi_conn *c);
void peerapi_wol(struct peerapi_conn *c);
void peerapi_wol_header(struct peerapi_conn *c, const char *name, const char *value);
#else
static inline void peerapi_wol(struct peerapi_conn *c)
{
    (void)c;
}
static inline void peerapi_wol_header(struct peerapi_conn *c, const char *name, const char *value)
{
    (void)c;
    (void)name;
    (void)value;
}
#endif
static inline int peerapi_is_doctor(const struct peerapi_conn *c)
{
    return UTS_HAS_PEERAPISERVER && UTS_HAS_DOCTOR && !peerapi_drive_local(c) &&
        !strcmp(c->path, "/v0/doctor");
}
#if !defined(UTS_OMIT_PEERAPISERVER) && !defined(UTS_OMIT_DOCTOR)
void peerapi_doctor(struct peerapi_conn *c);
void peerapi_doctor_close(struct peerapi_conn *c);
#else
static inline void peerapi_doctor(struct peerapi_conn *c)
{
    (void)c;
}
static inline void peerapi_doctor_close(struct peerapi_conn *c)
{
    (void)c;
}
#endif
/* Taildrop's /v0/put/ (peerapi_taildrop.c). Without taildrop (ts_omit_taildrop) the
 * path is unsupported, as in the reference, and nothing else here runs. */
#ifndef UTS_OMIT_TAILDROP
int peerapi_route_headers_done(void *ctx);
void peerapi_put(struct peerapi_conn *c);
void peerapi_put_header(struct peerapi_conn *c, const char *name, const char *value);
void peerapi_put_close(struct peerapi_conn *c);
#else
static inline int peerapi_route_headers_done(void *ctx)
{
    (void)ctx;
    return 0;
}
static inline void peerapi_put(struct peerapi_conn *c)
{
    peerapi_error(c, 404, "unsupported peerapi path");
}
static inline void peerapi_put_header(struct peerapi_conn *c, const char *name, const char *value)
{
    (void)c;
    (void)name;
    (void)value;
}
static inline void peerapi_put_close(struct peerapi_conn *c)
{
    (void)c;
}
#endif

static inline void peerapi_route_close(struct peerapi_conn *c)
{
    peerapi_cancel_pending(c);
    peerapi_doctor_close(c);
    peerapi_put_close(c);
    peerapi_drive_close(c);
}

#endif

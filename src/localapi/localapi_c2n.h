/* The c2n handler interface, internal to src/localapi/ and test/localapi/.
 * localapi_c2n.c parses the request, picks a handler from its routes table and
 * encodes its one reply as Go's httprec recorder and Response.Write do. A handler
 * area adds rows to the table there under its feature tag. */
#ifndef SUBSCALE_LOCALAPI_C2N_H
#define SUBSCALE_LOCALAPI_C2N_H
#include "control/control.h"
#include "ipn/ipn.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

/* A parsed request. path is URL.Path, unescaped; body is NUL-terminated. */
struct localapi_c2n_req {
    const char *method, *path, *query;
    const char *body;
    size_t len;
    uint8_t form; /* Content-Type is application/x-www-form-urlencoded */
};
struct localapi_c2n_res;
struct localapi_req;
typedef void localapi_c2n_handler(const struct localapi_c2n_req *q, struct localapi_c2n_res *r);

/* One reply per request. type NULL sniffs body as the recorder does; body NULL
 * writes no body at all (WriteHeader only), so nothing is sniffed. */
void localapi_c2n_reply(struct localapi_c2n_res *r, unsigned status, const char *type,
                        const void *body, size_t n);
/* http.Error: msg and a newline as nosniff plain text. */
void localapi_c2n_error(struct localapi_c2n_res *r, unsigned status, const char *msg);
/* writeJSON: a writer into the reply body, then json.Encoder's newline and
 * application/json at end. A body that overflows becomes a 500. */
struct json_w *localapi_c2n_json(struct localapi_c2n_res *r);
void localapi_c2n_json_end(struct localapi_c2n_res *r);
void localapi_c2n_json_stream(struct localapi_c2n_res *r, control_post_read_fn *read);
/* localapi_form_lookup over a c2n request. */
const char *localapi_c2n_form(const struct localapi_c2n_req *q, const char *key, char *out,
                              size_t cap);

/* Handlers outside localapi_c2n.c, each under its feature tag. */
#ifndef UTS_OMIT_ACME
localapi_c2n_handler localapi_c2n_cert_status;
#else
static inline void localapi_c2n_cert_status(const struct localapi_c2n_req *q,
                                            struct localapi_c2n_res *r)
{
    (void)q;
    static const char missing[] = "{\"Missing\":true}"; /* a minimal tailcfg.C2NTLSCertInfo */
    localapi_c2n_reply(r, 200, "application/json", missing, sizeof missing - 1);
}
#endif
#ifndef UTS_OMIT_OSROUTER
localapi_c2n_handler localapi_c2n_netfilter_kind;
#endif
#ifndef UTS_OMIT_POSTURE
localapi_c2n_handler localapi_c2n_posture_identity;
#endif
#define LOCALAPI_REMOTE_PREFIX "/remoteapi"
enum {
    LOCALAPI_REMOTE_MAX = 2
};
#ifndef UTS_OMIT_REMOTECONFIG
int localapi_c2n_remote_start(const uint8_t *request, size_t n, uint64_t timeout, const char *url);
void localapi_c2n_remote_release(void);
/* Opens a LocalAPI connection for one request. On success owns fd. */
struct localapi_req *localapi_remote_conn_open(int fd, uint64_t deadline);
void localapi_remote_conn_close(struct localapi_req *c);
void localapi_remote_conn_expire(struct localapi_req *c);
#else
static inline int localapi_c2n_remote_start(const uint8_t *request, size_t n, uint64_t timeout,
                                            const char *url)
{
    (void)request;
    (void)n;
    (void)timeout;
    (void)url;
    return -1;
}
static inline void localapi_c2n_remote_release(void)
{
}
static inline void localapi_remote_conn_expire(struct localapi_req *c)
{
    (void)c;
}
#endif
#ifndef UTS_OMIT_DEBUG
localapi_c2n_handler localapi_c2n_debug_prefs, localapi_c2n_debug_health,
    localapi_c2n_debug_metrics, localapi_c2n_debug_logging, localapi_c2n_debug_runtime,
    localapi_c2n_debug_sockstats, localapi_c2n_debug_netmap;
void localapi_c2n_netmap_release(void);
#else
static inline void localapi_c2n_netmap_release(void)
{
}
#endif
#ifndef UTS_OMIT_SSH
localapi_c2n_handler localapi_c2n_ssh_usernames;
#endif
#ifndef UTS_OMIT_TAILNETLOCK
localapi_c2n_handler localapi_c2n_tka_log;
#endif
#endif

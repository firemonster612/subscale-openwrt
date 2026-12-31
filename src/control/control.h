/* Control client: the seam between ipn and the control server.
 * Mirrors /src/tailscale/control/controlclient (Auto, Direct, Status).
 * One instance per daemon, so the state is a static singleton inside
 * control.c and the calls take no handle. Runs on the event loop; never blocks.
 *
 * ipn owns the keys, prefs and Hostinfo, and hands them in. control owns the
 * connection (key fetch, ts2021 dial, register, map poll, backoff) and the
 * netmap, and reports through struct control_cb. Nothing here calls ipn
 * except through those callbacks. */
#ifndef SUBSCALE_CONTROL_H
#define SUBSCALE_CONTROL_H
#include "base/byte_sink.h"
#include "base/key.h"
#include "netmap/netmap.h"
#include "netmap/netmap_limit.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

/* Login flags, as controlclient.LoginFlags. */
enum {
    CONTROL_LOGIN_INTERACTIVE = 1 << 0, /* may return an auth URL */
    CONTROL_LOGIN_EPHEMERAL = 1 << 1,
};
enum {
    CONTROL_MAP_FRAME_MAX = 256 * 1024 * 1024
};

/* What control reports after every state change, as controlclient.Status. */
struct control_status {
    const char *err; /* NULL, or a message in the reference's wording */
    int err_user_visible; /* Set for RegisterResponse.Error, as reference vizerror; not transport errors. */
    const char *auth_url;    /* NULL, or the URL the user must visit */
    uint8_t logged_in;       /* registered and authorized */
    uint8_t in_map_poll;     /* map stream is up */
    uint8_t maps_coalesced;  /* one status covers multiple applied MapResponses */
    const struct netmap *nm; /* NULL until the first map response; valid until the next callback */
    struct netmap_changes changes; /* what nm changed since the previous callback */
};

/* tailcfg.PingRequest, handed on once per new URL as Direct.isUniquePingRequest,
 * in arrival order. payload is the decoded c2n request; a longer one than
 * NETMAP_C2N_REQUEST_MAX arrives empty, as does a missing or invalid payload.
 * Only debug netmap requests may exceed CONTROL_PING_PAYLOAD.
 * Strings are borrowed for the callback; payload
 * may be overwritten. Up to CONTROL_PING_QUEUE requests wait their turn; a newer one
 * is dropped with a log line. */
enum {
    CONTROL_PING_PAYLOAD = 9 * 1024,
    CONTROL_PING_URL_MAX = 2048,
    CONTROL_PING_QUEUE = 4
};
struct netaddr;
struct control_ping {
    const char *url, *types;
    const struct netaddr *ip;
    uint8_t *payload;
    size_t payload_len;
    int noise, log;
};
/* RegisterRequest.NodeKeySignature, sent or received: a rotation chain of 15 node keys is
 * about 1.7 KB. */
enum {
    CONTROL_NKS_MAX = 2048
};
/* What control asks before each registration, as Direct.doLogin's loginOpt. followup: it
 * waits on the auth URL of the one before. must_regen: control answered the previous
 * registration with NodeKeyExpired, or with the NodeKeySignature in resign (then
 * resign_len > 0). */
struct control_login_attempt {
    unsigned flags; /* CONTROL_LOGIN_* */
    int logout, followup, must_regen;
    const uint8_t *resign;
    size_t resign_len;
};
/* The answer: public node keys only, since control never makes or keeps a private node key.
 * old is all zero for no OldNodeKey; the signature goes into nks[0..nks_len) (nks_cap
 * bytes). */
struct control_login_keys {
    struct node_public node, old;
    uint8_t *nks;
    size_t nks_cap, nks_len;
    const char *err; /* with CONTROL_KEYS_FAIL; static storage */
};
enum {
    CONTROL_KEYS_SEND, /* register with these keys */
    CONTROL_KEYS_DONE, /* register no more: count the login done and poll with node */
    CONTROL_KEYS_FAIL = -1
};
struct control_cb {
    void (*status)(void *ctx, const struct control_status *st);
    /* May be NULL. Returns nonzero to hold pr: control offers it again, ahead of
     * later requests, after control_ping_resume. */
    int (*ping)(void *ctx, const struct control_ping *pr);
    /* May be NULL. A non-logout login attempt is starting, before it needs the server. */
    void (*login_attempt)(void *ctx);
    /* Chooses a registration's keys: CONTROL_KEYS_*. */
    int (*login_keys)(void *ctx, const struct control_login_attempt *a,
                      struct control_login_keys *k);
    /* May be NULL. Control accepted the keys of the last registration, with an auth URL to
     * visit first when url is set; called before the status that reports it. */
    void (*login_accepted)(void *ctx, int url);
    /* May be NULL. The streaming map poll started (a response arrived) or ended, from
     * inside protocol dispatch: it must not call control. */
    void (*map_poll)(void *ctx, int in_poll);
};

/* Inputs ipn provides. Pointers must stay valid until control_shutdown. */
struct control_opts {
    const char *server_url; /* e.g. https://controlplane.tailscale.com */
    const struct machine_private *machine_key;
    const struct disco_public *disco_pub;
    const char *hostinfo_json; /* tailcfg.Hostinfo as ipn serializes it; copied */
    void *netmap_mem;          /* storage for netmap_init */
    size_t netmap_memlen;
    int userspace;
    const struct nl_public *nl_pub; /* the network-lock key, or NULL */
    /* The last client's netmap, on the same netmap_mem, stays published until the first
     * map response replaces it. */
    int keep_netmap;
};

int control_start(const struct control_opts *o, const struct control_cb *cb, void *ctx);
#ifndef UTS_OMIT_CACHENETMAP
/* Load a cached map before the poll, from a bounded stream of MapResponse JSON. */
typedef int control_cache_source(void *ctx, byte_sink_fn *feed, void *feed_ctx);
const struct netmap *control_load_cached_map(control_cache_source *read, void *ctx);
#endif
/* Logs in as Auto.Login; authkey may be NULL. Each registration's keys come from
 * control_cb.login_keys. */
enum {
    CONTROL_AUTHKEY_MAX = 1024 /* with its NUL */
};
void control_login(int flags, const char *authkey);
void control_logout(void); /* deregisters (expires the node key) */
/* The largest Hostinfo object, with its NUL: fixed fields, advertised routes and NetInfo. */
enum {
    CONTROL_HOSTINFO_MAX = 1792 + IPN_ROUTES_JSON + TAILCFG_NETINFO_JSON_MAX
};
/* Copies a valid Hostinfo object. Repeated invalid updates keep the last accepted object. */
void control_set_hostinfo(const char *hostinfo_json);
/* MapRequest.Endpoints and EndpointTypes, as Direct.SetEndpoints. At most
 * TAILCFG_MAX_ENDPOINTS are kept; a change sends an update. */
void control_set_endpoints(const struct tailcfg_endpoint *eps, size_t n);
/* Copies the active Warnable flags. A change sends a lite update. */
void control_set_health_flags(int router_unhealthy, const char *const *flags, size_t n);
void control_set_paused(int paused); /* stops map polling, as Auto.SetPaused */
/* MapRequest.TKAHead, as Auto.SetTKAHead: the tailnet lock head's text, or "". */
void control_set_tka_head(const char *head);
/* The netmap's peer filter (see netmap_set_filter), set after each control_start, and a
 * re-run on the published netmap after its verdicts changed. */
void control_set_peer_filter(netmap_filter_fn *f);
void control_refilter(void);
void control_shutdown(void);
/* Offers a held PingRequest again, from a timer. */
void control_ping_resume(void);
#ifndef UTS_OMIT_DEBUG
void control_debug_disco_key(const struct disco_public *key);
#endif

/* At most four delegated requests; each body is capped at 4 KiB. Callback runs
 * outside protocol dispatch, returns -1 to retry invalid JSON, 0 when handled.
 * NULL body reports timeout or shutdown. ctx identifies one cancellable request.
 * URLs ride the existing Noise connection regardless of their authority. */
enum {
    CONTROL_FETCH_MAX = 4,
    CONTROL_FETCH_BODY = 4096
};
typedef int control_fetch_cb(void *ctx, const char *body, size_t n);
int control_noise_get(const char *url, control_fetch_cb *cb, void *ctx);
/* One bounded request, replayed once if the peer refused the stream before
 * processing it. path may be a whole http(s) URL; raw requests with a relative
 * path use the reference's https://unused authority.
 * Request text is copied before returning. status=0 reports transport failure;
 * response borrows pool storage. */
enum control_request_style {
    CONTROL_REQUEST_RAW,
    CONTROL_REQUEST_MAP,
    CONTROL_REQUEST_REGISTER,
    CONTROL_REQUEST_JSON,
    CONTROL_REQUEST_FEATURE /* Raw request independent of map polling. */
};
/* The piece at offset, valid until the next read. Zero is EOF, SIZE_MAX is failure.
 * CONTROL_POST_WAIT pauses until control_noise_post_resume(ctx). A retry can ask
 * again from offset zero. ctx is the same pointer passed to control_noise_post. */
#define CONTROL_POST_WAIT (SIZE_MAX - 1)
typedef size_t control_post_read_fn(void *ctx, size_t offset, const char **data);
struct control_rpc {
    const char *method, *path, *body;
    size_t len;
    enum control_request_style style;
    /* NULL for the slot's 4 KiB, or where the response goes, up to reply_cap bytes (built
     * with tailnet lock, its one user). A response that does not fit arrives with
     * len == reply_cap and contents that are not it. */
    char *reply;
    size_t reply_cap;
    /* Optional continuation after body:len, only with control_noise_post. */
    control_post_read_fn *read;
    uint64_t timeout_ms; /* zero uses the default RPC timeout */
};
typedef void control_rpc_cb(void *ctx, unsigned status, const char *body, size_t len);
int control_noise_request(const struct control_rpc *req, control_rpc_cb *cb, void *ctx);
/* The same with a body of any length, borrowed until cb runs. */
int control_noise_post(const struct control_rpc *req, control_rpc_cb *cb, void *ctx);
#ifndef UTS_OMIT_REMOTECONFIG
void control_noise_post_resume(void *ctx);
#endif
/* Drops ctx's requests without their callbacks, for an owner going away. Every other
 * end (reply, failure, timeout, reset, logout) runs the request's own callback once. */
void control_noise_cancel(void *ctx);

#endif

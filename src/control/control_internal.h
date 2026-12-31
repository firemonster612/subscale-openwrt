/* Private to src/control/ and test/control/: the client state shared by the
 * session (control.c: requests and lifetime), its responses
 * (control_response.c) and its connection (control_conn.c: resolve, dial, TLS,
 * /key fetch, Noise upgrade). */
#ifndef SUBSCALE_CONTROL_INTERNAL_H
#define SUBSCALE_CONTROL_INTERNAL_H
#include "base/byte_sink.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "control/control.h"
#include "netmap/netmap.h"
#include "proto/ctrlconn.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/json_write.h"
#include "proto/ts2021.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

enum {
    CONTROL_WATCHDOG_MS = 120000,
    CONTROL_TX_CAP = 16384,
    CONTROL_RX_CAP = 4096,
    CONTROL_WARNABLE_FLAGS = 4,
    CONTROL_WARNABLE_FLAG_SIZE = 32,
    CONTROL_TKA_HEAD_SIZE = 64, /* MapRequest.TKAHead's text, with its NUL */
    CONTROL_AUTH_URL_CAP = 2048,
    CONTROL_REQUEST_PAGE = 4096,
    CONTROL_PROBLEM_MAX = 256,
    /* The most request body one HTTP/2 DATA frame carries inside one Noise record. */
    CONTROL_H2_DATA_MAX = TS2021_MAX_PLAINTEXT - H2_FRAME_HEADER_SIZE,
    /* Raw Hostinfo, quoted endpoints (NETADDR_PORT_TEXT_MAX bytes plus quotes and
     * comma) and decimal types (3 digits plus comma), auth key, follow-up URL and
     * warning flags at six bytes per escaped byte, and the base64 node-key signature.
     * Allow 1024 more bytes for the keys, TKAHead, fixed values, field names and
     * punctuation. */
    CONTROL_REQUEST_MAX = CONTROL_HOSTINFO_MAX +
        TAILCFG_MAX_ENDPOINTS * (NETADDR_PORT_TEXT_MAX + 3 + 4) +
        6 *
            (CONTROL_AUTHKEY_MAX + CONTROL_AUTH_URL_CAP +
             CONTROL_WARNABLE_FLAGS * CONTROL_WARNABLE_FLAG_SIZE) +
        4 * ((CONTROL_NKS_MAX + 2) / 3) + 1024,
    CONTROL_REQUEST_CAP = (CONTROL_REQUEST_MAX + CONTROL_REQUEST_PAGE - 1) / CONTROL_REQUEST_PAGE *
        CONTROL_REQUEST_PAGE
};
/* The connection's phase (control_phase.c), whose one writer control_phase_enter aborts on a
 * step its successor table lacks. control_conn.c steps it through the dial, /key fetch and
 * upgrade, and back to IDLE when it closes the connection; control_mux.c sets SESSION once
 * HTTP/2 starts; control_retry.c sets BACKOFF after a failure; control.c sets IDLE on start and
 * when the backoff ends, and OFF on stop. */
enum control_phase {
    CONTROL_PHASE_OFF,
    CONTROL_PHASE_IDLE,
    CONTROL_PHASE_RESOLVING,
    CONTROL_PHASE_CONNECTING,
    CONTROL_PHASE_TLS_HANDSHAKE,
    CONTROL_PHASE_KEY,
    CONTROL_PHASE_KEY_DONE, /* the /key fetch succeeded; control_conn_advance starts the upgrade */
    CONTROL_PHASE_UPGRADE,
    CONTROL_PHASE_SESSION,
    CONTROL_PHASE_BACKOFF
};
/* The client's state lives in the one file that writes each part, and the others call its
 * functions: the session (control.c), HTTP/2 (control_mux.c), the connection's phase
 * (control_phase.c), the connection (control_conn.c), the work timer, pending failure and
 * backoff (control_retry.c), the request streams and keys (control_request.c), the
 * registration reply and the JSON parser (control_response.c), lite updates (control_lite.c),
 * the map stream and its netmap (control_map.c), MapRequest inputs (control_mapreq.c), fetch
 * slots (control_fetch.c) and PingRequests (control_ping.c).
 *
 * Each part keeps its big buffers outside its reset state, so control_start leaves their pages
 * untouched until used. Every buffer is written before it is read, as on any reconnect. */

/* health.Tracker's map poll input (control_map_health.c): control_start passes it the
 * client's callbacks; then a map response arrived, or the stream ended. */
#ifndef UTS_OMIT_HEALTH
void control_map_health_start(const struct control_cb *cb, void *ctx);
void control_map_poll_received(void);
void control_map_poll_ended(void);
#else
static inline void control_map_health_start(const struct control_cb *cb, void *ctx)
{
    (void)cb;
    (void)ctx;
}
static inline void control_map_poll_received(void)
{
}
static inline void control_map_poll_ended(void)
{
}
#endif
/* The map stream's state that lasts a client's life (control_map.c), cleared by control_start. */
void control_map_start(void);
/* The map stream gives up its netmap memory, which the caller may reuse: no idle discard is
 * pending or armed by a frame dropped later. control_shutdown calls it before closing the
 * connection. */
void control_map_stop(void);
int control_map_parsing(void);
/* The netmap the map stream decodes into (control_map.c), which status reports once a response
 * commits; only control_map.c changes it. control_start puts a new client's on its memory,
 * unless ipn keeps the last client's. */
const struct netmap *control_netmap(void);
void control_map_init(void *mem, size_t len);
/* What the published map changed since the last call, for the status callback. */
struct netmap_changes control_map_changes(void);
/* A streaming poll starts: Direct creates a fresh map session for each. */
void control_map_poll_started(void);
/* Whether map requests ask for zstd: not once a map's window was too big to decode. */
int control_maps_compressed(void);
/* Each part's per-connection state back to "no connection", for control_close_connection,
 * which calls them in this order; a field added to a part is cleared by its function.
 * The map stream (control_map.c): drop the frame in progress and any JSON it staged, and note
 * when the poll ended. */
void control_map_disconnected(void);
/* The requests in flight (control_request.c): their streams, the lite update's deadline and
 * a registration reply not yet acted on. */
void control_requests_disconnected(void);
/* HTTP/2 over Noise (control_mux.c): not started, the EarlyNoise preamble not yet read. */
void control_mux_disconnected(void);
/* The session (control.c): no map poll, and no map waiting to be reported. */
void control_session_disconnected(void);

/* The session (control.c), for the other parts. Protocol callbacks schedule work;
 * control_work makes every lifetime change.
 *
 * A map response committed: the next status reports it and the map poll, from control_work
 * outside protocol dispatch. */
void control_report_map(void);
/* Report a failure (control_retry.c) to ipn now; visible: err is for the user to read. */
void control_report_failure(const char *err, int visible);
/* Whether the peer said that it did not process the request. */
static inline int control_stream_unprocessed(int err)
{
    return err == H2_END_REFUSED || err == H2_END_GOAWAY;
}
/* Schedule a new connection for a logout the peer did not process, once per logout. */
int control_retry_logout(int err);
/* The session's one deadline, on whatever it waits for: the dial, TLS, HTTP/2 setup, the
 * registration reply or the next map frame. Past it, the session fails with what it waited
 * for. */
void control_watchdog_set(uint64_t ms);
void control_watchdog_stop(void);
/* The last Hostinfo JSON object ipn gave the session, which requests carry verbatim. */
const char *control_hostinfo(void);
/* Ask ipn's login_keys for the next registration's keys, with what the session knows of the
 * attempt; must_regen as for control_choose_keys. Returns the callback's CONTROL_KEYS_*. */
int control_ask_keys(int must_regen, struct control_login_keys *k);
/* RegisterRequest's NLKey, Auth, Expiry, Followup and Ephemeral, from the session. */
void control_write_registration(struct json_w *w);
/* Hand pr to ipn's ping callback, if the client runs and ipn gave one. Returns nonzero when
 * ipn holds pr, to offer it again after control_ping_resume. */
int control_offer_ping(const struct control_ping *pr);
/* control_start ran and control_shutdown has not. */
int control_running(void);
/* A login, logout or pause asked for a new connection, and control_work has not made it. */
int control_restarting(void);
/* Running, and no deregistration that control_logout asked for is unfinished: a Noise request
 * may still start or wait for its turn. */
int control_accepting_requests(void);
/* Registered and authorized, and not logging out. */
int control_logged_in(void);
/* Logged in, with no login, logout or restart waiting. Feature queries ignore map pause. */
int control_settled(enum control_request_style style);

/* Reconnect scheduling and backoff (control_retry.c). Every file records a failure through
 * control_problem; control_work then backs off. */
void control_schedule(void);
/* Cancel the scheduled step: for control_shutdown, or a test that takes the step itself. */
void control_unschedule(void);
/* Forget the pending failure, any wait and the backoff's growth, for control_start. */
void control_retry_start(void);
/* Forget the pending failure and any wait before the next attempt; the backoff's growth
 * stays. */
void control_retry_reset(void);
/* The failure recorded since the last attempt, or NULL. */
const char *control_failure(void);
/* Drop the pending failure to try again at once: the next address, or TLS on 443. */
void control_failure_clear(void);
/* The backoff starts again from its shortest wait, or jumps to its longest. */
void control_backoff_reset(void);
void control_backoff_saturate(void);
/* The wait a server asked for before the next attempt, in ms, or 0 for the usual backoff. */
uint64_t control_server_wait(void);
void control_set_server_wait(uint64_t ms);
/* Wait one backoff step before the next attempt, without recording a failure. */
void control_retry_later(void);
/* The one buffer for a formatted failure message, CONTROL_PROBLEM_MAX bytes: format into it,
 * then pass it to control_problem or control_problem_visible. */
char *control_problem_message(void);
void control_problem(const char *why);
/* control_problem for an error the server wrote for the user, as the reference's vizerror:
 * RegisterResponse.Error and the registration rate limit. */
void control_problem_visible(const char *why);
void control_back_off(void);
/* Start the session's HTTP/2 connection once Noise is ready, its frames going to write
 * (control_noise_write); idempotent. */
int control_start_h2(byte_sink_fn *write);
/* The HTTP/2 connection (control_mux.c): the /key fetch's over TLS, then the session's over
 * Noise. Others open, feed and end streams on it; only control_mux.c starts and drops it. */
struct h2_conn *control_h2(void);
/* Start the HTTP/2 connection afresh with cb, on the buffer it keeps for its life. */
int control_h2_init(const struct h2_cb *cb);
/* control_start_h2 ran on this connection: the session's HTTP/2 is up or coming up. */
int control_h2_started(void);
/* HTTP/2 runs over Noise, past the EarlyNoise preamble, and the server's SETTINGS came: the
 * session may open streams. */
int control_session_up(void);
/* Noise plaintext: the optional EarlyNoise preamble, then HTTP/2 frames. */
int control_plaintext(void *ctx, const uint8_t *p, size_t n);

/* The connection's phase (control_phase.c): step it, aborting on a step the table lacks, and
 * read it. */
void control_phase_enter(enum control_phase next);
enum control_phase control_phase_current(void);

/* Connection, for the session. */
/* The server URL's authority, as requests name it, and its host without brackets or port. */
const char *control_conn_authority(void);
const char *control_conn_host(void);
/* Reset the connection to the server URL, with its socket and fallback callbacks, for a client
 * whose Noise handshakes use machine_key. Returns 0, or -1 for a URL the client cannot dial. */
int control_conn_init(const char *server_url, const struct machine_private *machine_key);
/* Resolve the control host; the connection proceeds from the event loop. */
int control_conn_connect(void);
/* Move a finished /key fetch on to the Noise upgrade, or retry a failed or
 * stalled plain-HTTP upgrade over TLS. Returns 1 when it took a step. */
int control_conn_advance(void);
/* Whether the socket queue has room for one more full Noise record. */
int control_conn_has_room(void);
/* Drop the socket, TLS, Noise and every stream that rode on them. */
void control_close_connection(void);
/* Write to the connection's transport: its socket, or TLS over it. */
int control_conn_write(void *ctx, const uint8_t *p, size_t n);
int control_head_write(void *ctx, const uint8_t *p, size_t n);
/* h2_cb.write for the session: one authenticated Noise record per frame. */
int control_noise_write(void *ctx, const uint8_t *p, size_t n);

/* The /key fetch (control_key.c), for the connection. Start it on control_conn_write, over
 * HTTP/2 when TLS chose h2, entering KEY; feed it what arrives, which enters KEY_DONE once the
 * server's Noise key is in, or records a failure. */
int control_key_request(const char *authority, int h2);
int control_key_feed(const uint8_t *p, size_t n);
/* The server's Noise key, once the fetch reached KEY_DONE. */
const struct machine_public *control_key_server(void);

/* Responses, for the session. */
/* HTTP/2 callbacks for register, map and lite-update streams; control_start_h2 adds write. */
extern const struct h2_cb control_callbacks;
/* The reply to the registration in flight (control_response.c): RegisterResponse's AuthURL
 * and Error, NodeKeyExpired, and the NodeKeySignature to re-sign, resign_len bytes of resign.
 * done: the reply ended and waits for the session to act on it. */
struct control_register_reply {
    char url[CONTROL_AUTH_URL_CAP], error[256];
    int done, expired;
    size_t resign_len;
    uint8_t resign[CONTROL_NKS_MAX];
};
const struct control_register_reply *control_register_reply(void);
/* The JSON parser, which the EarlyNoise preamble and then RegisterResponse use in turn: start
 * a value nobody reads (the preamble), and feed the value being parsed, NULL and 0 to end it.
 * control_json_feed returns json_feed's result. */
void control_json_ignore(void);
int control_json_feed(const uint8_t *p, size_t n);
/* A registration request goes out: forget the last reply and parse the next. */
void control_register_begin(void);
/* The session acted on the reply, or the connection that carried it closed. */
void control_register_forget(void);

/* PingRequests (control_ping.c): take a finished response's request and hand it
 * to control_cb.ping from a timer, outside protocol dispatch. */
void control_ping_take(void);
void control_ping_reset(void);

/* Lite updates (control_lite.c). */
/* Reset for a new client, with no update sent yet and the first one due. */
void control_lite_start(void);
/* End the wait a 429 set, for a restart or shutdown. */
void control_lite_stop(void);
/* A MapRequest input changed (Hostinfo, endpoints, health, TKAHead or disco key): bump the
 * update generation, so the session sends one lite update unless one already carries it. */
void control_inputs_changed(void);
/* A login (including key regeneration) needs its own initial lite update. */
void control_lite_forget_sent(void);
/* No lite request is in flight or waiting out a 429, and an input changed since the last one
 * the server acknowledged. */
int control_lite_due(void);
/* A lite request went out: it carries the current generation, under its own deadline. */
void control_lite_sent(void);
/* The lite request's 200 arrived: its deadline starts again. */
void control_lite_reply_started(void);
/* The wait in ms a 429 to the lite request set before the next one, or 0. */
uint64_t control_lite_retry_after(void);
void control_lite_rate_limited(uint64_t wait_ms);
/* The lite request's reply ended: acknowledge its generation unless it failed or was rate
 * limited, and wait out a 429. */
void control_lite_ended(void);
/* The connection closed: drop the lite request's deadline; a 429's wait goes on. */
void control_lite_disconnected(void);

/* Steps that test/control drives directly. */
void control_work(struct loop_timer *t);
/* control_mapreq.c: MapRequest.DiscoKey, DebugFlags, Endpoints, EndpointTypes and TKAHead. */
void control_write_map_inputs(struct json_w *w);
/* Forget the inputs of the last client, for control_start, and take this one's disco key and
 * userspace mode. */
void control_map_inputs_start(const struct control_opts *o);
void control_send_body(void);
int control_choose_keys(int must_regen);
/* The next registration asks ipn for its keys afresh, without a NodeKeySignature; map
 * requests keep the node key. A client's first registration chooses every key, so a new
 * client never sends the last one's. */
void control_keys_forget(void);
int control_open_request(const char *method, const char *path, const char *authority,
                         const char *scheme, enum control_request_style style, size_t len);
/* The requests the session sends: a registration (login or logout), the streaming map poll,
 * and the lite update that reports changed MapRequest inputs without peers. */
enum control_request_kind {
    CONTROL_KIND_REGISTER,
    CONTROL_KIND_POLL,
    CONTROL_KIND_LITE
};
int control_request(enum control_request_kind kind);
/* The stream a request of this kind runs on, or 0 when none is in flight. */
uint32_t control_request_stream(enum control_request_kind kind);
/* The request of this kind is over: its reply ended or the session acted on it. */
void control_request_ended(enum control_request_kind kind);
/* A request body is still going out; the next request waits for it. */
int control_request_sending(void);
int control_cancel_maps(void);
void control_map_data(const uint8_t *p, size_t n);
void control_headers(void *ctx, uint32_t sid, int status, const struct h2_field *field);
void control_end(void *ctx, uint32_t sid, int err);
int control_fetch_headers(uint32_t sid, int status);
int control_fetch_data(uint32_t sid, const uint8_t *p, size_t n);
int control_fetch_end(uint32_t sid, int err);
void control_fetch_wake(void);
int control_feature_pending(void);
/* How control_fetch_end_all ends the fetches in flight. */
enum control_fetch_end {
    /* The connection closed: fail those whose stream rode on it or whose response is in; an
     * RPC fails for good, a GET retries on the next connection. Fetches waiting for a session,
     * and one waiting for the next connection after a GOAWAY, wait on. */
    CONTROL_FETCH_END_DISCONNECTED,
    /* A login, logout or shutdown: fail every fetch for good. */
    CONTROL_FETCH_END_FOR_GOOD
};
void control_fetch_end_all(enum control_fetch_end how);
#endif

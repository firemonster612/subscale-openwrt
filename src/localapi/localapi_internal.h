/* LocalAPI's handler interface, internal to src/localapi/ and test/localapi/.
 * The server's files (tools/checks/structure.py: LOCALAPI_SERVER) own connections, HTTP
 * framing and permissions. A handler sees one opaque request, reads it through the accessors
 * below and answers it with one reply, a deferred reply or a stream. An endpoint is one row of
 * localapi_routes (localapi_routes.c) plus its handler in an area file. */
#ifndef SUBSCALE_LOCALAPI_INTERNAL_H
#define SUBSCALE_LOCALAPI_INTERNAL_H
#include "proto/http1.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* A request on one connection and the response it gets. Only the server
 * defines it (tools/checks/structure.py: localapi-opaque). */
struct localapi_req;
typedef void localapi_handler(struct localapi_req *r);
/* Sees each request header, lower-cased, as it is parsed and before the handler runs. */
typedef void localapi_header_fn(struct localapi_req *r, const char *name, const char *value);

/* Method sets for the route table. */
enum {
    LOCALAPI_GET = 1,
    LOCALAPI_HEAD = 2,
    LOCALAPI_POST = 4,
    LOCALAPI_PATCH = 8,
    LOCALAPI_PUT = 16,
    LOCALAPI_DELETE = 32,
    LOCALAPI_ANY = 0xff
};
/* A route's write_methods when no method needs write access: the bit no parsed method has,
 * so zero stays invalid and a row cannot leave the column unset. */
enum {
    LOCALAPI_WRITE_NONE = 0x40
};
enum localapi_wrong_method {
    LOCALAPI_WRONG_NONE,
    LOCALAPI_WRONG_WANT_GET,
    LOCALAPI_WRONG_WANT_POST,
    LOCALAPI_WRONG_WANT_GET_TARGETS,
    LOCALAPI_WRONG_WANT_PUT_FILE,
    LOCALAPI_WRONG_GET_REQUIRED,
    LOCALAPI_WRONG_POST_REQUIRED,
    LOCALAPI_WRONG_METHOD_NOT_ALLOWED,
    LOCALAPI_WRONG_ONLY_GET,
    LOCALAPI_WRONG_ONLY_PATCH,
    LOCALAPI_WRONG_ONLY_POST,
    LOCALAPI_WRONG_UNSUPPORTED_METHOD,
    LOCALAPI_WRONG_USE_GET,
    LOCALAPI_WRONG_USE_GET_OR_POST,
    LOCALAPI_WRONG_USE_POST,
    LOCALAPI_WRONG_PREFER_POST,
    LOCALAPI_WRONG_COUNT
};
enum localapi_header_hook {
    LOCALAPI_HEADER_NONE,
    LOCALAPI_HEADER_DEBUG,
    LOCALAPI_HEADER_DIAL,
    LOCALAPI_HEADER_SERVE,
    LOCALAPI_HEADER_FILE_PUT,
    LOCALAPI_HEADER_COUNT
};
enum localapi_body_kind {
    LOCALAPI_BODY_BUFFERED,
    LOCALAPI_BODY_BUGREPORT,
    LOCALAPI_BODY_UPLOAD,
    LOCALAPI_BODY_PROFILE_DATA,
    LOCALAPI_BODY_COUNT
};
struct localapi_route {
    const char *path;        /* after /localapi/v0/; a trailing '/' serves every path below it */
    localapi_handler *serve; /* NULL for a path the reference leaves unregistered: 404 */
    const char *denied;      /* the reference's 403 text for a method needing write access */
    uint32_t methods;        /* the methods served */
    uint8_t write_methods;   /* methods only root, the daemon uid or operator may use */
    uint8_t wrong_method;    /* enum localapi_wrong_method, used outside the method set */
    uint8_t header_hook;     /* enum localapi_header_hook */
    uint8_t body_kind;       /* enum localapi_body_kind */
};
extern const struct localapi_route localapi_routes[];
extern const size_t localapi_route_count;
/* A method's bit in struct localapi_route, one no route has for a method LocalAPI does not know. */
unsigned localapi_method_bit(const char *method);
/* The reply to a method r does not take. */
unsigned localapi_wrong_method_status(const struct localapi_route *r);
const char *localapi_wrong_method_text(const struct localapi_route *r);

/* feature.ErrUnavailable's text: what the reference answers for a feature it was built without. */
#define LOCALAPI_UNAVAILABLE "feature not included in this build"

enum {
    LOCALAPI_FILE_WAITERS = 32
};

/* Request. LOCALAPI_CONNS_MAX clients at once, each with at most one request. */
enum {
    LOCALAPI_CONNS_MAX = 8,
    LOCALAPI_QUERY_MAX = 256,
    LOCALAPI_STATE_MAX = 272
};
int localapi_permit_write(const struct localapi_req *r);
/* Whether a local client of uid may write: root, the daemon's user or the operator. */
int localapi_uid_may_write(uid_t uid);
uint64_t localapi_deadline(const struct localapi_req *r);
int localapi_user_name(uid_t uid, char out[256]);
int localapi_is_socket(const char *path);
void localapi_serve_authorize(struct localapi_req *r, void (*done)(struct localapi_req *));
uid_t localapi_uid(const struct localapi_req *r);
int localapi_is_remote(const struct localapi_req *r);
/* The method as sent: "GET", "PATCH", ... */
const char *localapi_method(const struct localapi_req *r);
/* The path after its route's row: "a/b" for /localapi/v0/files/a/b, "" for an exact route. */
const char *localapi_path_rest(const struct localapi_req *r);
/* Decoded, bounded X-Tailscale-Reason; "" when absent. */
const char *localapi_reason(const struct localapi_req *r);
/* Receive a large request incrementally. Each batch pauses input until resume;
 * data=NULL ends the body. cancel runs if the client disconnects. */
enum {
    LOCALAPI_RECEIVE_BATCH = 4096
};
typedef void localapi_upload_fn(struct localapi_req *r, const uint8_t *data, size_t len);
void localapi_receive(struct localapi_req *r, localapi_upload_fn *body, void (*cancel)(void *));
void localapi_receive_resume(struct localapi_req *r);
/* At the upload route's dispatch, Content-Length or -1 for chunked. */
int64_t localapi_receive_length(const struct localapi_req *r);
/* When replying to an upload before all input has been read. */
void localapi_close_after_reply(struct localapi_req *r);
/* Transfer fd ownership, streaming a regular file with Content-Length. */
void localapi_send_file(struct localapi_req *r, int fd, int64_t size);
/* Raw query text, borrowed until the handler returns. */
const char *localapi_query_text(const struct localapi_req *r);
/* The first value of query parameter name, URL-decoded as url.ParseQuery
 * does, in out; NULL if absent or larger than LOCALAPI_QUERY_MAX. */
const char *localapi_query(const struct localapi_req *r, const char *name,
                           char out[LOCALAPI_QUERY_MAX]);
/* The request body, complete before the handler runs. One too large for the
 * server's buffer never reaches a handler: the server answers 413. The bytes
 * and length are borrowed until the handler returns. */
const char *localapi_body(const struct localapi_req *r, size_t *len);
/* Whether the request's Content-Type says its body is application/x-www-form-urlencoded. */
int localapi_is_form(const struct localapi_req *r);
/* Whether a Content-Type value's media type is application/x-www-form-urlencoded, in any case
 * and with or without parameters, as mime.ParseMediaType reads it. */
/* The parts of an HTTP request that Go's Request.FormValue reads. */
struct localapi_form_request {
    const char *method, *query, *body;
    size_t len;
    uint8_t form; /* the body is application/x-www-form-urlencoded */
};
/* Request.FormValue: field key of a form-encoded POST, PUT or PATCH body, else of the query.
 * NULL when the field is malformed or does not fit cap. */
const char *localapi_form_lookup(const struct localapi_form_request *q, const char *key, char *out,
                                 size_t cap);
/* localapi_form_lookup over this request. */
const char *localapi_form_value(struct localapi_req *r, const char *key, char *out, size_t cap);
/* LOCALAPI_STATE_MAX bytes, zeroed and aligned for any scalar, that live as long as the
 * request: where a handler keeps what it needs after it returns. Reach it only through
 * LOCALAPI_STATE. */
void *localapi_state_area(struct localapi_req *r);
/* Declares static type *name(struct localapi_req *r), the request's state area as a type, and
 * fails the build if type does not fit it. */
#define LOCALAPI_STATE(name, type) \
    static inline type *name(struct localapi_req *r) \
    { \
        return localapi_state_area(r); \
    } \
    _Static_assert(sizeof(type) <= LOCALAPI_STATE_MAX, #type " fits the request state")

/* The longest reply head the server writes: status line, LocalAPI's headers and a few more. */
enum {
    LOCALAPI_HEAD_MAX = 640,
    LOCALAPI_CHUNKING_SIZE = 2048 /* net/http's buffer before it commits to chunks */
};
/* The quota of LocalAPI's fixed tables (connections, dial relays): whether uid, which holds
 * owned of the table's n slots, may take free slot i. Slot zero is root's, and any other uid
 * holds at most half the table. */
static inline int localapi_slot_allowed(uid_t uid, unsigned i, unsigned owned, unsigned n)
{
    return !uid || (i && owned < n / 2);
}
void localapi_dial_close(void);
/* direct is a Dial-Addr for a caller-owned connection, or NULL to take the
 * socket and its 101 response head. The caller owns the returned fd. */
int localapi_dial_reply(struct localapi_req *r, const char *direct, char head[LOCALAPI_HEAD_MAX],
                        size_t *len);

/* Replies. A handler gives exactly one, now or after localapi_defer. JSON is
 * built in one shared scratch buffer, so one reply is built at a time. */
/* The control server's ClientVersion JSON, when the prefs check for updates and it sent one,
 * else NULL; and the tailcfg.ClientVersion object written from it. */
const char *localapi_shown_client_version(size_t *len);
void localapi_client_version(struct json_w *w, const char *s, size_t n);
void localapi_json_init(struct json_w *w);
/* Reserves room for a reply with route-sized pieces. Queues a 503 if the buffer is busy. */
int localapi_reserve_large_reply(struct localapi_req *r);
/* json.Encoder output of w, compact or tab-indented, newline-terminated. A
 * body too large for the connection's buffer becomes a 500. */
void localapi_reply_json(struct localapi_req *r, unsigned status, const struct json_w *w);
void localapi_reply_json_indented(struct localapi_req *r, unsigned status, const struct json_w *w);
/* localapi_stream.c: a bounded scratch document with a trailing newline, streamed past the
 * buffer. The stream retains a copy if the connection cannot queue it on the first pull. */
void localapi_reply_encoded(struct localapi_req *r, const struct json_w *w);
/* Renders a document synchronously, retaining its bytes only if the reply needs more pulls.
 * The writer can be called twice before returning. max bounds the rendered body. */
struct localapi_document {
    void (*write)(struct json_w *, const void *);
    const char *indent;
    size_t max;
    enum json_window_ending ending;
};
void localapi_reply_document(struct localapi_req *r, const struct localapi_document *doc,
                             const void *ctx);
/* json.Encoder output of a one-member object {key: text}, or of {} when text is NULL. */
void localapi_reply_member(struct localapi_req *r, unsigned status, const char *key,
                           const char *text);
/* json.MarshalIndent output: tab-indented with no trailing newline. */
void localapi_reply_json_marshaled(struct localapi_req *r, const struct json_w *w);
/* http.Error: msg as plain text with a trailing newline. */
void localapi_reply_error(struct localapi_req *r, unsigned status, const char *msg)
    __attribute__((cold));
void localapi_reply_no_content(struct localapi_req *r);
/* A bounded body after one extra header; 200 is application/json, any other status plain text. */
void localapi_reply_header(struct localapi_req *r, unsigned status, struct http1_header extra,
                           const char *body, size_t len);
/* One bounded body with an explicit content type, or NULL for no type. */
void localapi_reply_bytes(struct localapi_req *r, unsigned status, const char *type,
                          const char *body, size_t len);
#ifndef UTS_OMIT_TAILDROP
/* Reply with a retained Content-Length but no bytes, then close the connection. */
void localapi_reply_truncated(struct localapi_req *r, unsigned status, const char *type, long len);
#endif
/* The reply comes later, from a callback with r as its context; the
 * connection reads no further requests until then. If the client goes away
 * first, cancel(r) runs (when given) and a later reply is dropped. */
void localapi_defer(struct localapi_req *r, void (*cancel)(void *ctx));
/* localapi_defer for a callback that reads the body: it stays until the reply. */
void localapi_defer_with_body(struct localapi_req *r, void (*cancel)(void *ctx));

/* Streams: a 200 application/json body produced in pieces, framed as net/http
 * frames a handler's writes: a body that ends within its first 2048 bytes gets
 * a Content-Length, a longer one is chunked. A piece source writes the next
 * piece into out (at most cap bytes) and returns its length or one of these:
 * END: the body is complete.
 * FULL: the piece needs more than cap; it is asked again once the client
 *   drains, and a piece that does not fit an empty buffer ends the response.
 * WAIT: open-ended; what was written is flushed (http.Flusher) and later
 *   chunks come from localapi_stream_write until the client goes away. */
#define LOCALAPI_STREAM_END ((size_t)0)
#define LOCALAPI_STREAM_FULL ((size_t)-1)
#define LOCALAPI_STREAM_WAIT ((size_t)-2)
typedef size_t localapi_piece_fn(struct localapi_req *r, char *out, size_t cap);
/* Replies with a stream whose pieces the server pulls from next as the
 * client drains them, so its size is not bounded by a buffer. */
void localapi_stream(struct localapi_req *r, localapi_piece_fn *next);
/* Set cleanup for a dropped stream. The source clears it when it finishes. */
void localapi_stream_cleanup(struct localapi_req *r, void (*cleanup)(void *));
void localapi_watch_cancel(void *ctx);
void localapi_stream_begin(struct localapi_req *r, localapi_piece_fn *next, const char *type);
/* Switches to a larger output buffer borrowed until the stream is detached. */
#ifndef UTS_OMIT_LOGTAIL
void localapi_logtap_buffer(struct localapi_req *r, char *out, size_t cap);
#endif
void localapi_stream_write(struct localapi_req *r, const char *s, size_t n);
/* Like localapi_stream_write for a client that may fall behind: a chunk that does not fit
 * behind what the client has not read yet, with room left for the body's end, is dropped and
 * the stream stays open. Returns -1 when it was dropped. */
int localapi_stream_offer(struct localapi_req *r, const char *s, size_t n);
#ifndef UTS_OMIT_CAPTURE
int localapi_stream_offer_parts(struct localapi_req *r, const void *a, size_t a_len, const void *b,
                                size_t b_len);
#endif
void localapi_stream_end(struct localapi_req *r);
/* Pulls a subscriber's piece source again from where it waits, as when the stream began. */
void localapi_stream_restart(struct localapi_req *r);
/* What a stream's subscriber listens to, which localapi_stream_each selects it by. */
enum localapi_subscription {
    LOCALAPI_NO_SUBSCRIPTION,
    LOCALAPI_CAPTURE
};
/* localapi_stream for a subscriber that localapi_stream_each finds by subscription. */
void localapi_subscribe(struct localapi_req *r, localapi_piece_fn *next, const char *type,
                        enum localapi_subscription subscription);
/* Visits the waiting subscribers of subscription; other streams are isolated. */
void localapi_stream_each(enum localapi_subscription subscription,
                          void (*visit)(struct localapi_req *, const void *), const void *ctx);

/* localapi_steps.c: a JSON document written in steps into the output buffer as the client
 * drains it, so its size is bounded by the data, not a buffer. Each step writes the next part
 * through w from the reply's copy of the cursor, advances the cursor and returns nonzero
 * while more parts follow. The output is the document indented with indent (NULL for
 * compact), ending as given. A step reads current state, as status does: one that overflows w
 * fails the reply, a 500 when nothing was sent and a closed connection after. A step too big
 * for an empty output buffer is sent in parts, each from a run that must repeat what earlier
 * parts sent or the reply fails the same way. */
enum {
    LOCALAPI_STEP_CURSOR_MAX = 40
};
typedef int localapi_step_fn(struct json_w *w, void *cursor);
struct localapi_steps {
    localapi_step_fn *step;
    const char *indent, *type;
    enum json_window_ending ending;
};
struct localapi_step_progress {
    const struct localapi_steps *how;
    uint32_t sent, sent_hash;
    uint8_t done;
    struct json_resume at;
    union {
        unsigned char bytes[LOCALAPI_STEP_CURSOR_MAX];
        int64_t align;
    } cursor;
};
void localapi_steps_init(struct localapi_step_progress *s, const struct localapi_steps *how,
                         const void *cursor, size_t len);
size_t localapi_steps_piece(struct localapi_step_progress *s, char *out, size_t cap);
void localapi_reply_steps(struct localapi_req *r, const struct localapi_steps *how,
                          const void *cursor, size_t len);
/* Compact array whose cursor uses the space saved by tracking only the outer array.
 * element writes the next standalone value and updates the cursor, or returns 0 at EOF. */
enum {
    LOCALAPI_ARRAY_CURSOR_MAX = LOCALAPI_STATE_MAX - 2 * sizeof(uint32_t)
};
size_t localapi_array_steps_piece(struct localapi_req *r, char *out, size_t cap,
                                  localapi_step_fn *element);
void localapi_notify_raw(const char *body, size_t len);
/* localapi_notify.c: ipn.Notify as json.Encoder writes it to a watch with mask, without the
 * newline; session is the watch's SessionID, or NULL to leave it out. The same for a
 * notification injected by debug action=notify (an ipn.Notify JSON object), and the error for
 * one that sets a member this build cannot inject, or NULL. */
struct ipn_notify;
struct localapi_notify_profiles;
void localapi_notify_write(struct json_w *w, const struct ipn_notify *n, const char *session,
                           uint64_t mask, struct localapi_notify_profiles *profiles);
void localapi_notify_write_injected(struct json_w *w, const char *body, size_t len, uint64_t mask,
                                    struct localapi_notify_profiles *profiles);
enum {
    LOCALAPI_NOTIFY_TOKEN_MAX = 2049
};
int localapi_notify_injectable(const char *body, size_t len);
void localapi_status_write(struct json_w *w, int peers);

/* Area helpers: what one area file defines for another. */
struct netmap;
struct netaddr;
struct nm_node;
const struct nm_node *localapi_node_by_id(const struct netmap *m, int64_t id);
/* localapi_services.c: the first service VIP of this family, or an unset
 * address when not found. */
void localapi_service_address(const struct netmap *m, const char *name, int family,
                              struct netaddr *out);
/* localapi_status_values.c: Status's members before Peer, as one compact JSON
 * object; and the PeerStatus of a netmap node, self before the first map,
 * or a retained engine peer with only peer_key set. */
void localapi_status_head(struct json_w *w);
void localapi_status_peer(struct json_w *w, const struct netmap *m, const struct nm_node *n,
                          int self, const uint8_t *peer_key);
const char *localapi_file_target_error(void);
/* localapi_array.c: a piece source's body for a sorted JSON array: '[', the elements separated
 * by ',', then "]\n", or empty_text when there is no element. element writes into w the
 * element that follows after in the array's order and its sort key into key, and returns 1; it
 * returns 0 when no element follows, and -1 when the next one cannot be read now. */
enum {
    LOCALAPI_ARRAY_KEY_MAX = 256
};
typedef int localapi_element_fn(struct json_w *w, const char *after,
                                char key[LOCALAPI_ARRAY_KEY_MAX]);
size_t localapi_array_piece(struct localapi_req *r, char *out, size_t cap,
                            localapi_element_fn *element, const char *empty_text);

#endif

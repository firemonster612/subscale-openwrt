/* Shared state of the bounded HTTP server and its reverse proxy. */
#ifndef SUBSCALE_SERVE_HTTP_INTERNAL_H
#define SUBSCALE_SERVE_HTTP_INTERNAL_H
#include "conn/conn.h"
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
enum {
    SERVE_HEAD_MAX = 8192,
    SERVE_HEAD_MS = 30000,
    SERVE_IDLE_MS = 120000,
    /* How long an Expect: 100-continue upload waits for the backend before it may flow. */
    SERVE_CONTINUE_MS = 1000,
    /* Most headers a caller passes to serve_http_respond. */
    SERVE_RESPONSE_FIELDS = 4
};
/* Where a connection is: TLS once, HEAD through LOCAL for each request, and UPGRADE once
 * a 101 hands both sides to the splice. A cleared connection is in TLS; serve_http_enter
 * makes every step, a plain connection's first step to HEAD included. */
enum serve_http_phase {
    SERVE_HTTP_TLS,  /* the client's TLS handshake; zero, so a cleared connection starts here */
    SERVE_HTTP_H2,   /* negotiated HTTP/2, driven by serve_h2.c */
    SERVE_HTTP_HEAD, /* reading the client's request head */
    SERVE_HTTP_DIAL, /* resolving and dialing the proxy's backend */
    SERVE_HTTP_H2_BACKEND, /* relaying with an HTTP/2 backend */
    SERVE_HTTP_H2_RETRY,   /* waiting to retry a request the backend did not process */
    SERVE_HTTP_REQUEST,    /* writing the request head to the backend */
    SERVE_HTTP_RELAY,      /* relaying bodies and reading the backend's response head */
    SERVE_HTTP_RESPONSE,   /* writing the backend's response head to the client */
    SERVE_HTTP_LOCAL,      /* writing a response the server makes itself */
    SERVE_HTTP_UPGRADE     /* spliced after a 101 */
};
/* A serve_http_respond length: a body of unknown length streams after the head. */
#define SERVE_BODY_UNKNOWN UINT64_MAX
/* The Expect: 100-continue handshake of a proxied upload, apart from backend 1xx heads. */
enum serve_continue {
    SERVE_CONTINUE_NONE,
    SERVE_CONTINUE_WAIT,  /* the body waits for the backend's 100 or a timer */
    SERVE_CONTINUE_WRITE, /* a 100 Continue is due to the client */
    SERVE_CONTINUE_SENT,  /* the body flows */
    /* The final response came before the whole body: stop reading it and close. */
    SERVE_CONTINUE_ABANDONED
};
/* How the proxy reaches its backend, from the Proxy URL's scheme. */
enum serve_backend_scheme {
    SERVE_BACKEND_HTTP,
    SERVE_BACKEND_H2C,
    SERVE_BACKEND_HTTPS,
    SERVE_BACKEND_HTTPS_INSECURE
};
enum serve_file_body {
    SERVE_FILE_BYTES,
    SERVE_FILE_LISTING
};
/* How much of a directory listing has been sent. */
enum serve_listing {
    SERVE_LISTING_PREFIX,
    SERVE_LISTING_ROWS,
    SERVE_LISTING_DONE
};
/* One request's exchange: the head being read or written and each direction's parser and
 * body progress. serve_http.c clears it whole before the next request on the connection;
 * the routing, proxy and response code write the framing they decide here.
 * A side's body progress is two facts: valid[side] counts the bytes from sent in that
 * side's relay buffer that its parser has checked and the other side has not yet taken,
 * and done[side] says the parser has seen the body's end. All four pairs occur:
 *   !done, !valid  more of the body must be read;
 *   !done,  valid  checked bytes wait to be written, and more follow;
 *    done,  valid  the body's last bytes wait to be written;
 *    done, !valid  the body is forwarded. Only then may the client side's connection
 *                  take its next request or keep a self-made response's connection.
 * expect gates the client's body: it is not read while WAIT or ABANDONED. */
struct serve_http_exchange {
    struct http1 parser[2];
    size_t head_used, head_sent, valid[2];
    uint64_t h2_content_length; /* declared length when the HTTP/1 adapter must chunk */
    enum serve_continue expect;
    uint8_t done[2], response, close_after, is_head, chunked, local_body, grpc, h2_retries;
    char upgrade[64]; /* the Upgrade the request asked of the proxied backend */
};
/* One HTTP connection, its fields grouped by the files that own them. */
struct serve_h2;
struct serve_h2_backend;
struct serve_h2_stream;
struct serve_http_conn {
    struct serve_h2 *h2;
    struct serve_h2_stream *h2_stream;
    struct serve_h2_backend *h2_backend;
    /* Admission, both sides and the deadline, opened and closed through serve.c. */
    struct serve_stream stream;
    struct serve_http_exchange exchange;
    /* The file or directory listing a file handler is sending (serve_file*.c). */
    struct {
        uint64_t left;
        int fd;
        enum serve_listing listing;
        enum serve_file_body body;
        union {
            char name[256]; /* directory listing cursor */
            struct httpfile_body content;
        };
    } file;
    /* The step serve_http.c drives. */
    enum serve_http_phase phase;
    /* The proxied backend (serve_proxy*.c). */
    struct {
        enum serve_backend_scheme scheme;
        char name[256];
    } backend;
    /* The client. */
    struct netaddr peer;
    uint8_t idle, funnel;
    /* The head being read or written, or a piece of a self-made body. */
    char head[SERVE_HEAD_MAX];
};
/* One request's head. target is the raw request-target, origin its origin-form path and
 * query (inside target), and path that path unescaped. */
struct serve_http_request {
    const char *sni, *service;
    char *origin;
    char method[64], host[SERVE_KEY_MAX], target[SERVE_HEAD_MAX], path[SERVE_HEAD_MAX];
    char connection[SERVE_HEAD_MAX], upgrade[64];
    char range[256], modified[64], unmodified[64], ifrange[256], ifmatch[256], ifnone[256];
    unsigned hosts, expect;
};
struct serve_head {
    char data[SERVE_HEAD_MAX];
    size_t len;
    int error;
    int packed; /* lowercase name and value strings for HTTP/2 */
};
/* The line buffer serve_http_parse parses heads in, which serve_http_dispatch lends to
 * the handler it runs: for a path, a Location or a rendered directory listing, until
 * serve_http_respond copies it. Its contents last until the next serve_http_parse. */
struct serve_scratch {
    char line[SERVE_HEAD_MAX];
};
/* The head a rewrite fills before copying it to c->head. Rewrites run one at a time, so the
 * proxy's request and response rewrites and HTTP/2's request conversion share it. */
struct serve_head *serve_head_scratch(void);
/* An HTTP/2 stream uses the same exchange engine and admission as HTTP/1.1. */
struct serve_http_conn *serve_http_open(uint16_t port, const char *service,
                                        const struct netaddr *peer, unsigned flags);
void serve_http_drive(struct serve_http_conn *c, unsigned events);
void serve_http_wake(struct serve_http_conn *c);
const char *serve_http_sni(struct serve_http_conn *c);
/* The entity html.EscapeString writes for c, or NULL when c stays as it is. */
/* Whether c stays unescaped in a URL path, as net/url's EscapedPath leaves it. */
int serve_path_plain(unsigned char c);
/* Choose the downstream HTTP version and require EOF for HTTP/1.0. */
unsigned serve_http_response_minor(struct serve_http_conn *c);
/* Start a response the server makes itself. The caller's headers (NULL names are skipped)
 * get framing headers, Date and, when the connection will close, Connection: close.
 * A non-NULL body is the len bytes sent after the head; with a NULL body, len bytes
 * (or SERVE_BODY_UNKNOWN) follow from serve_file_next. HEAD requests and the
 * bodiless statuses (1xx, 204, 304) send no body. */
void serve_http_respond(struct serve_http_conn *c, unsigned code, const struct http1_header *h,
                        size_t n, const char *body, uint64_t len);
void serve_http_error(struct serve_http_conn *c, unsigned code);
void serve_http_reply(struct serve_http_conn *c, unsigned code, const char *text, size_t len);
void serve_http_close(struct serve_http_conn *c);
void serve_file(struct serve_http_conn *c, const struct serve_http_request *r, const char *path,
                const char *mount, struct serve_scratch *scratch);
/* What a self-made body's producer left in c->head: a piece to send, or nothing more. */
enum serve_piece {
    SERVE_PIECE_FAILED = -1,
    SERVE_PIECE_END,
    SERVE_PIECE_READY
};
enum serve_piece serve_file_next(struct serve_http_conn *c);
void serve_file_close(struct serve_http_conn *c);
void serve_http_redirect(struct serve_http_conn *c, const struct serve_http_request *r,
                         const char *target, struct serve_scratch *scratch);
void serve_http_clean_path(char *out, const char *path);
void serve_http_connected(struct serve_http_conn *c);
void serve_http_next_request(struct serve_http_conn *c);
/* Step c to next; aborts on a step serve_http.c's successor table lacks. */
void serve_http_enter(struct serve_http_conn *c, enum serve_http_phase next);
/* Parse the complete request head in c->head and run its handler. */
void serve_http_dispatch(struct serve_http_conn *c, const struct netmap *map,
                         struct serve_view cfg);
/* Parse the complete head in c->head with parser[side], passing each field to cb. Returns
 * -1, or the parser's result. */
int serve_http_parse(struct serve_http_conn *c, enum serve_side side, http1_header_cb *cb,
                     void *ctx);
/* The routing fields of the head in c->head, or NULL. Every call reuses one record. */
struct serve_http_request *serve_http_metadata(struct serve_http_conn *c, enum serve_side side);
void serve_proxy_dial(struct serve_http_conn *c, char *host);
void serve_proxy_request(struct serve_http_conn *c, const struct netmap *map,
                         struct serve_http_request *r, struct serve_view handler,
                         const char *mount);
int serve_proxy_response(struct serve_http_conn *c);
void serve_head_field(struct serve_head *head, const char *name, const char *value);
/* 1 when name is a field only Serve sets, which the client's request must not carry. */
int serve_proxy_identity_field(const char *name);
/* The identity fields for c's client: the Funnel marker, or the tailnet user and the
 * app capabilities in caps that the user's node holds. */
void serve_proxy_identity(struct serve_head *head, const struct netmap *map,
                          const struct serve_http_conn *c, struct serve_view caps);
struct serve_view serve_http_handler(struct serve_view cfg, const struct netmap *map,
                                     const struct serve_http_request *r, uint16_t port,
                                     char mount[SERVE_HEAD_MAX]);
#endif

/* Bounded HTTP/1 request and response decoding and callback-based request output. */
#ifndef SUBSCALE_HTTP1_H
#define SUBSCALE_HTTP1_H
#include "base/byte_sink.h"
#include <stddef.h>
#include <stdint.h>
enum {
    HTTP1_MORE = 0,
    HTTP1_DONE = 1,
    HTTP1_UPGRADE = 2,
    HTTP1_ERROR = -1,
    HTTP1_LINE_MAX = 1024,
    HTTP1_HEADERS_MAX = 65536
};
/* Names are lowercase, values are trimmed. Borrowed strings last only through
 * the callback. Trailers are included. Nonzero aborts the parser. */
typedef int http1_header_cb(void *ctx, const char *name, const char *value);
typedef int http1_headers_cb(void *ctx);
typedef void http1_status_cb(void *ctx, const char *status);
/* Returns larger request-line storage with the used bytes copied and updates cap, or NULL. */
typedef char *http1_target_grow_cb(void *ctx, size_t used, size_t *cap);
struct http1_header {
    const char *name, *value;
};
enum {
    HTTP1_NO_LENGTH = -2
}; /* empty request with neither framing header */
struct http1_request {
    const char *method, *target, *host;
    const struct http1_header *headers;
    size_t count;
    int64_t length;
};
/* net/captivedetection's GET of host's /generate_204?t=<Unix seconds>, uncached; a
 * challenge, when not NULL, goes in X-Tailscale-Challenge. The request borrows c, host
 * and challenge. */
struct http1_captive {
    char target[sizeof "/generate_204?t=-9223372036854775808"];
    struct http1_header headers[2];
};
struct http1_request http1_captive_request(struct http1_captive *c, const char *host,
                                           const char *challenge);
/* Write a head, using chunked framing when length is -1. Inputs must be valid
 * HTTP text without CR/LF and fit the 1 KiB request-head bound. */
int http1_write_head(const struct http1_request *request, byte_sink_fn *write, void *ctx);
/* Same request encoder with caller-supplied storage for a larger head. */
int http1_write_head_in(const struct http1_request *request, char *head, size_t cap,
                        byte_sink_fn *write, void *ctx);
/* Write "HTTP/1.minor status reason" and CRLF into out. Returns the length, or 0 when
 * it does not fit cap. */
size_t http1_status_line(char *out, size_t cap, unsigned minor, unsigned status);
/* Write "HTTP/1.minor status reason", the headers in order and the blank line into out.
 * Returns the length, or 0 when it does not fit cap. */
size_t http1_response_head_version(char *out, size_t cap, unsigned minor, unsigned status,
                                   const struct http1_header *h, size_t n);
static inline size_t http1_response_head(char *out, size_t cap, unsigned status,
                                         const struct http1_header *h, size_t n)
{
    return http1_response_head_version(out, cap, 1, status, h, n);
}
/* Emit one chunk, or the final empty chunk for n=0. */
int http1_write_chunk(byte_sink_fn *write, void *ctx, const uint8_t *data, size_t n);
/* Frame the n bytes at data as one chunk in place: the hex size line moves them forward and
 * a CRLF follows. n=0 writes the last chunk. Returns the framed length, or 0 when it
 * would exceed cap. */
size_t http1_chunk_frame(char *data, size_t n, size_t cap);
struct http1 {
    uint64_t remaining;
    size_t used, headers;
    http1_header_cb *header;
    byte_sink_fn *body;
    void *ctx;
    /* Optional caller-owned storage for a long request line; headers still use line. */
    char *target_line;
    size_t target_cap;
    http1_target_grow_cb *target_grow;
    /* Optional caller-owned line storage, used for every line. */
    char *line_buffer;
    size_t line_cap;
    http1_headers_cb *headers_done;
    /* Optional view of the response line's status text, including its numeric code. */
    http1_status_cb *status_line;
    /* Optional bound on a request's line and header bytes, instead of HTTP1_HEADERS_MAX.
     * With it set, a header line longer than its storage is cut to fit (cut is set while
     * it is passed on) rather than failing, unless it frames the body. */
    size_t headers_max;
    unsigned status;
    /* Set no_body before reading a HEAD response, and informational to have an interim (1xx)
     * response's fields passed on too. A request records its HTTP/1.x minor. */
    uint8_t state, cr, has_length, chunked, request, no_body, informational, minor, cut,
        skip_long_headers;
    char line[HTTP1_LINE_MAX];
};
/* Response headers are delivered for the final or switching-protocols response, and for
 * interim ones with informational set. */
void http1_init(struct http1 *p, http1_header_cb *header, byte_sink_fn *body, void *ctx);
/* Parse one request instead of a response. The request line reaches header
 * as ":method" and ":path" (the raw request-target, query included). Without
 * Content-Length or chunked encoding the request has no body. Re-init for the
 * next request on a kept-alive connection. */
void http1_init_request(struct http1 *p, http1_header_cb *header, byte_sink_fn *body, void *ctx);
/* Go's reason phrase for the status codes LocalAPI uses, else "". */
const char *http1_reason(unsigned status);
/* used returns exactly how many bytes were consumed. DONE and UPGRADE leave
 * following bytes untouched. Feed n=0 at EOF. Errors are sticky.
 * Supports 1xx, Content-Length, chunked and EOF-delimited bodies. */
int http1_feed(struct http1 *p, const uint8_t *in, size_t n, size_t *used);
/* Writes r's head with Content-Length in one call, then its r->length body bytes. Inputs
 * are not checked: they must be valid HTTP text without CR/LF, and the head must fit
 * 1 KiB. Returns 0 or -1. Callbacks consume all bytes or fail. Do not supply
 * Host/Content-Length in r's headers. */
int http1_request(const struct http1_request *r, const uint8_t *body, byte_sink_fn *write,
                  void *ctx);
/* Whether a comma-separated header value contains token, ignoring case and OWS. */
int http1_header_token(const char *list, const char *token);
/* Whether a lowercase field is hop-by-hop. Transfer-Encoding and Trailer are
 * handled by the caller according to how it forwards the body. */
int http1_hop_header(const char *name, const char *connection);
/* Emit the parsed framing header, if present. Call before feeding body bytes. */
int http1_write_framing(const struct http1 *p, http1_header_cb *header, void *ctx);
#endif

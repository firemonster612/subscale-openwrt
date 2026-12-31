/* The CLI's LocalAPI client, after client/local: one blocking request per connection to
 * the daemon's socket. Every request head comes from lc_write_head, which adds the host,
 * Tailscale-Cap and the request reason. Calls that can meet a deadline return enum
 * lc_result; the others return 0 or cli_fail's 1. */
#ifndef SUBSCALE_CLI_HTTP_H
#define SUBSCALE_CLI_HTTP_H
#include "base/byte_sink.h"
#include "base/feature.h"
#include "cli/cli_json.h"
#include "dns/dns_limits.h"
#include "netmap/netmap_peers.h"
#include "proto/http1.h"
#include "tailcfg/appc_limits.h"
#include <stddef.h>
#include <stdint.h>

/* Storage for the commands that still collect their responses whole. A status costs about
 * 2 KiB per peer. Connector RouteInfo and DNS answers have separate bounds. */
enum {
    CLI_STATUS_RESPONSE_MAX = 64 * 1024 + NETMAP_MAX_PEERS * 2048,
    CLI_APPC_RESPONSE_MAX = UTS_HAS_APPCONNECTORS * (APPC_STORE_MAX + 2),
    CLI_STATUS_APPC_RESPONSE_MAX = CLI_STATUS_RESPONSE_MAX > CLI_APPC_RESPONSE_MAX
        ? CLI_STATUS_RESPONSE_MAX
        : CLI_APPC_RESPONSE_MAX,
    /* Resolver strings may expand to six JSON bytes per byte of arena. Each resolver
     * and bootstrap record also fits within that ratio, including its JSON syntax. */
    CLI_DNS_RESOLVER_ALLOWANCE = 6 * (DNS_NETMAP_CAP + DNS_OS_BASE_RESERVE),
    CLI_DNS_RESPONSE_MAX = 4 * ((DNS_MAX_ANSWER + 2) / 3) + CLI_DNS_RESOLVER_ALLOWANCE +
        sizeof "{\"Bytes\":\"\",\"Resolvers\":[]}\n",
    /* Keep the existing ceiling when the arena bound overestimates it. */
    CLI_DNS_RESPONSE_CEILING = 2 * 1024 * 1024,
    CLI_DNS_RESPONSE_CAP = CLI_DNS_RESPONSE_MAX < CLI_DNS_RESPONSE_CEILING
        ? CLI_DNS_RESPONSE_MAX
        : CLI_DNS_RESPONSE_CEILING,
    CLI_RESPONSE_MAX = UTS_HAS_DNS && CLI_DNS_RESPONSE_CAP > CLI_STATUS_APPC_RESPONSE_MAX
        ? CLI_DNS_RESPONSE_CAP
        : CLI_STATUS_APPC_RESPONSE_MAX,
    CLI_HTTP_READ_CHUNK = 4096
};

enum lc_result {
    CLI_LC_OK,
    CLI_LC_FAILED,  /* the CLI error says why, unless the call says it records nothing */
    CLI_LC_DEADLINE /* the deadline passed first; nothing recorded */
};
/* The transport's clock: CLOCK_MONOTONIC nanoseconds. */
int64_t lc_now(void);
/* A deadline timeout_ns from now, for lc_request.deadline. */
int64_t lc_deadline(int64_t timeout_ns);
/* Whether a nonzero deadline has passed. */
int lc_expired(int64_t deadline);
/* The time left before deadline in poll(2) milliseconds, rounded up: 0 once it has passed,
 * and no more than limit_ms unless that is -1. No deadline leaves limit_ms. */
int lc_wait_ms(int64_t deadline, int limit_ms);

struct lc_request {
    const char *method, *path;
    /* Sent after Tailscale-Cap and X-Tailscale-Reason. */
    const struct http1_header *headers;
    size_t count;
    /* Sent after the head when not NULL; otherwise the caller streams length bytes after
     * lc_write_head, or chunks when length is -1. */
    const char *body;
    int64_t length;
    /* From lc_deadline; bounds the connect and the wait for the response. 0: none. */
    int64_t deadline;
};
/* Start a CLI invocation and its LocalAPI startup grace period. */
void lc_init(void);
/* The reason the following requests carry in X-Tailscale-Reason; NULL or "" for none. */
void lc_set_reason(const char *reason);
/* fixTailscaledConnectError: returns code, but when the last request could not
 * reach the daemon, replaces the error with the reference's "failed to connect". */
int lc_fix_connect_error(int code);
/* Connects to the daemon and returns the socket, or -1 after failing with "Failed to
 * connect to local Tailscale daemon for <path> ...". */
int lc_dial(const char *path);
/* Dials, writes q's head and its body when it has one: CLI_LC_OK with the socket in fd, for the
 * caller to read; CLI_LC_DEADLINE, or CLI_LC_FAILED with the error recorded. */
enum lc_result lc_open(const struct lc_request *q, int *fd);
/* Writes q's head to fd. Returns -1 with errno set, recording nothing, so the caller
 * can name the failure. */
int lc_write_head(int fd, const struct lc_request *q);
/* byte_sink_fn over a connected fd (ctx points at it), for streamed request bodies. */
int lc_write(void *ctx, const uint8_t *p, size_t n);
/* Feeds the response on fd to p until it is complete, then closes fd. CLI_LC_FAILED, for a
 * broken response, records nothing, so the caller can name the failure. */
enum lc_result lc_read(int fd, struct http1 *p);
/* One request whose response streams to p's callbacks. A failed write fails with
 * "<method> <path>: <error>", a broken response with "... invalid or truncated response". */
enum lc_result lc_exchange(const struct lc_request *q, struct http1 *p);

struct lc_response;
/* Where lc_stream sends a response with the status the caller wants. */
struct lc_sink {
    http1_header_cb *header; /* each response header, whatever the status; or NULL */
    byte_sink_fn *body;      /* body pieces of at most CLI_HTTP_READ_CHUNK bytes; NULL drops them */
    void *ctx;               /* for both */
    unsigned status;         /* set by lc_stream: the response's status, 0 when none came */
    int (*check_status)(const struct lc_response *, unsigned); /* NULL uses lc_check_status */
};
/* One request whose response streams to sink when its status is want. Any other status's
 * body becomes client/local's error, as lc_check_status words it. 0, or cli_fail's 1 with
 * lc_exchange's or lc_check_status's error. */
int lc_stream(const struct lc_request *q, unsigned want, struct lc_sink *sink);

struct json_parser;
/* GET a complete JSON document, feeding its tokens to a caller-initialized parser. */
int lc_get_json(const char *path, struct json_parser *parser);

/* A response collected whole. body is NUL-terminated and valid until the next request;
 * it lies in a CLI_RESPONSE_MAX buffer the caller may edit in place. */
/* The whole-response buffer for a streaming command that makes no nested LocalAPI calls. */
char *lc_response_buffer(void);

struct lc_response {
    unsigned status;
    size_t len;
    char *body;
};
/* The response body as a JSON fragment. */
static inline struct cli_json_view lc_json(const struct lc_response *r)
{
    return (struct cli_json_view){r->body, r->len};
}
/* One request collected whole, whatever its status; failures as lc_exchange's. */
enum lc_result lc_send(const struct lc_request *q, struct lc_response *r);
/* client/local's send: q collected whole, and a status other than want fails with the
 * daemon's {"Error"} text, else "<code> <reason>: <body>". 0, or cli_fail's 1. */
int lc_expect(const struct lc_request *q, unsigned want, struct lc_response *r);
/* lc_expect of a POST of n bytes of body (NULL for none). */
int lc_post(const char *path, const void *body, size_t n, unsigned want, struct lc_response *r);
/* lc_expect of a GET wanting 200. */
int lc_get(const char *path, struct lc_response *r);
/* lc_get into caller storage, leaving the shared response buffer alone: for a response the
 * caller still reads after its next request. */
int lc_get_into(const char *path, char *buffer, size_t cap, struct lc_response *r);
/* PingWithOpts: a POST of path bounded by timeout_ns. Failures, the status included,
 * are wrapped as "error <cause>: ". */
enum lc_result lc_ping_call(const char *path, int64_t timeout_ns, struct lc_response *r);
/* Fails with client/local's error for a status other than want. */
int lc_check_status(const struct lc_response *r, unsigned want);

#endif

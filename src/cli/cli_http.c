/* Own the blocking LocalAPI HTTP transport and its bounded response storage. */
#define _GNU_SOURCE
#include "cli/cli_http.h"
#include "base/ascii.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/sock.h"
#include "base/version.h"
#include "cli/cli.h"
#include "cli/cli_conndiag.h"
#include "cli/cli_poll.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <sys/time.h> // IWYU pragma: keep -- struct timeval; musl defines it in bits/alltypes.h.
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

/* The client's state between requests, one value each for the process:
 * last_dial_failed: whether the latest request's connect failed; every dial sets it, and
 *   lc_fix_connect_error reads it.
 * request_reason: set by lc_set_reason, sent by every request head.
 * process_start_ms: when lc_init started this invocation, safesocket's processStartTime.
 * response: the body lc_send collects, valid until the next request. */
static uint64_t process_start_ms;
static int last_dial_failed;
static const char *request_reason;
static char response[CLI_RESPONSE_MAX];

char *lc_response_buffer(void)
{
    return response;
}

void lc_init(void)
{
    process_start_ms = loop_now();
    last_dial_failed = 0;
    request_reason = NULL;
}

void lc_set_reason(const char *reason)
{
    request_reason = reason;
}

int lc_fix_connect_error(int code)
{
    return code && last_dial_failed
        ? cli_fail("failed to connect to local tailscaled; it doesn't appear to be running")
        : code;
}

int64_t lc_now(void)
{
    return (int64_t)loop_now_ns();
}
int64_t lc_deadline(int64_t timeout_ns)
{
    int64_t now = lc_now();
    return timeout_ns > INT64_MAX - now ? INT64_MAX : now + timeout_ns;
}
int lc_expired(int64_t deadline)
{
    return deadline && lc_now() >= deadline;
}
int lc_wait_ms(int64_t deadline, int limit_ms)
{
    if (!deadline)
        return limit_ms;
    int64_t left = deadline - lc_now();
    if (left <= 0)
        return 0;
    int ms = left / 1000000 > INT32_MAX - 1 ? INT32_MAX : (int)((left + 999999) / 1000000);
    return limit_ms >= 0 && limit_ms < ms ? limit_ms : ms;
}

/* A Unix connect blocks only while the daemon's accept backlog is full. Linux bounds that
 * wait by SO_SNDTIMEO and then fails with EAGAIN, so under a deadline the timeout is the time
 * left; a signal ends the wait early with EINTR. */
static int connect_by(int s, const struct sockaddr_un *a, socklen_t len, int64_t deadline)
{
    if (deadline) {
        int ms = lc_wait_ms(deadline, -1);
        // NOLINTNEXTLINE(misc-include-cleaner) -- musl defines struct timeval in bits/alltypes.h.
        struct timeval wait = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000L};
        if (!ms) /* past it: one attempt that cannot wait, as 0 would wait forever */
            wait.tv_usec = 1;
        if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof wait))
            return -1;
    }
    return connect(s, (const struct sockaddr *)a, len);
}

/* safesocket's tailscaledStillStarting: the daemon has two seconds from process start to
 * answer, or five while a tailscaled process exists. */
static bool tailscaled_still_starting(void)
{
    uint64_t elapsed = loop_now() - process_start_ms;
    if (elapsed < 2000)
        return true;
    return elapsed <= 5000 && cli_tailscaled_exists();
}

/* safesocket.ConnectContext retries every 250 ms while tailscaled is still starting. An
 * earlier command deadline still bounds the wait. */
static int connect_local(const struct sockaddr_un *a, socklen_t len, int64_t deadline)
{
    int error;
    for (;;) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0 && !connect_by(fd, a, len, deadline))
            return fd;
        error = errno;
        if (fd >= 0)
            close(fd);
        bool starting = tailscaled_still_starting(); /* the age at this failure, as Go */
        if (lc_expired(deadline) || !starting)
            break;
        unsigned delay = (unsigned)lc_wait_ms(deadline, 250);
        (void)loop_poll_until(NULL, 0, loop_now() + delay);
        if (lc_expired(deadline)) /* the deadline passed during the wait: no further dial */
            break;
    }
    errno = error;
    return -1;
}

static int dial(const char *path, int64_t deadline)
{
    const char *socket_path = cli_socket_path();
    const char *q = strchr(path, '?');
    struct sockaddr_un a;
    socklen_t len = sock_unix_address(&a, socket_path);
    int s = len ? connect_local(&a, len, deadline) : -1;
    last_dial_failed = s < 0;
    if (!last_dial_failed)
        return s;
    int e = errno; /* from the address, the socket or the connect, whichever failed */
    cli_fail("Failed to connect to local Tailscale daemon for %.*s; not running? Error: "
             "dial unix %s: connect: %s",
             (int)(q ? q - path : (long)strlen(path)), path, socket_path, go_errno_text(e));
    return -1;
}
int lc_dial(const char *path)
{
    return dial(path, 0);
}

int lc_write(void *ctx, const uint8_t *p, size_t n)
{
    int fd = *(int *)ctx;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

enum {
    REASON_MAX = 255,
    HEADERS_MAX = 8
};
/* X-Tailscale-Reason carries the reason in standard base64. */
static int reason_too_long(void)
{
    return request_reason && strlen(request_reason) > REASON_MAX;
}
int lc_write_head(int fd, const struct lc_request *q)
{
    struct http1_header headers[HEADERS_MAX] = {{"Tailscale-Cap", TS_CAP_VERSION}};
    char encoded[(REASON_MAX + 2) / 3 * 4 + 1];
    size_t count = 1;
    if (reason_too_long() || q->count > HEADERS_MAX - 2) {
        errno = EMSGSIZE;
        return -1;
    }
    if (request_reason && *request_reason) {
        base64_encode(encoded, (const uint8_t *)request_reason, strlen(request_reason));
        headers[count++] = (struct http1_header){"X-Tailscale-Reason", encoded};
    }
    for (size_t i = 0; i < q->count; i++)
        headers[count++] = q->headers[i];
    const struct http1_request request = {q->method, q->path, "local-tailscaled.sock",
                                          headers,   count,   q->length};
    return http1_write_head(&request, lc_write, &fd);
}

enum lc_result lc_open(const struct lc_request *q, int *fd)
{
    if (reason_too_long()) {
        cli_fail("disconnect reason too long");
        return CLI_LC_FAILED;
    }
    *fd = dial(q->path, q->deadline);
    if (*fd < 0)
        return lc_expired(q->deadline) ? CLI_LC_DEADLINE : CLI_LC_FAILED;
    if (lc_write_head(*fd, q) ||
        (q->body && q->length > 0 && lc_write(fd, (const uint8_t *)q->body, (size_t)q->length))) {
        int e = errno;
        close(*fd);
        if (lc_expired(q->deadline))
            return CLI_LC_DEADLINE;
        cli_fail("%s %s: %s", q->method, q->path, go_errno_text(e));
        return CLI_LC_FAILED;
    }
    return CLI_LC_OK;
}

/* SetVersionMismatchHandler: warn once if the daemon is another version. */
static int on_response_header(void *ctx, const char *name, const char *value)
{
    static int warned;
    (void)ctx;
    if (!strcmp(name, "tailscale-version") && strcmp(value, TS_VERSION_LONG) != 0 && !warned++)
        fd_printf(2, "Warning: client version \"%s\" != tailscaled server version \"%s\"\n",
                  TS_VERSION_LONG, value);
    return 0;
}

struct body_sink {
    char *buf;
    size_t len, cap;
};
static int collect(void *ctx, const uint8_t *p, size_t n)
{
    struct body_sink *b = ctx;
    if (n > b->cap - b->len)
        return -1;
    memcpy(b->buf + b->len, p, n);
    b->len += n;
    return 0;
}

static enum lc_result read_until(int fd, struct http1 *p, int64_t deadline)
{
    uint8_t buffer[CLI_HTTP_READ_CHUNK];
    int state = HTTP1_MORE;
    if (!p->header)
        p->header = on_response_header;
    while (state == HTTP1_MORE) {
        if (deadline) {
            struct pollfd wait = {fd, POLLIN, 0};
            int ms = lc_wait_ms(deadline, -1);
            int ready = ms ? poll(&wait, 1, ms) : 0;
            if (ready < 0 && errno == EINTR)
                continue;
            if (ready < 0) {
                close(fd);
                return CLI_LC_FAILED;
            }
            if (!ready) {
                close(fd);
                return CLI_LC_DEADLINE;
            }
        }
        ssize_t got = read(fd, buffer, sizeof buffer);
        size_t used;
        state = http1_feed(p, buffer, got > 0 ? (size_t)got : 0, &used);
        if (got <= 0 && state == HTTP1_MORE)
            state = HTTP1_ERROR;
    }
    close(fd);
    return state == HTTP1_DONE ? CLI_LC_OK : CLI_LC_FAILED;
}
enum lc_result lc_read(int fd, struct http1 *p)
{
    return read_until(fd, p, 0);
}

enum lc_result lc_exchange(const struct lc_request *q, struct http1 *p)
{
    p->no_body = !strcmp(q->method, "HEAD");
    int fd = -1;
    enum lc_result rc = lc_open(q, &fd);
    if (rc != CLI_LC_OK)
        return rc;
    rc = read_until(fd, p, q->deadline);
    if (rc == CLI_LC_FAILED)
        cli_fail("%s %s: invalid or truncated response", q->method, q->path);
    return rc;
}

/* One request collected into sink. */
static enum lc_result fetch(const struct lc_request *q, struct body_sink *sink,
                            struct lc_response *r)
{
    struct http1 p;
    http1_init(&p, on_response_header, collect, sink);
    enum lc_result rc = lc_exchange(q, &p);
    if (rc != CLI_LC_OK)
        return rc;
    sink->buf[sink->len] = 0;
    *r = (struct lc_response){p.status, sink->len, sink->buf};
    return CLI_LC_OK;
}
enum lc_result lc_send(const struct lc_request *q, struct lc_response *r)
{
    struct body_sink sink = {response, 0, sizeof response - 1};
    return fetch(q, &sink, r);
}

/* client/local's bestError: a JSON body's "error" field (Go matches the key
 * case-insensitively, and LocalAPI writes "Error"). */
struct error_field {
    struct json_path path;
    char text[1024];
};
static int error_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct error_field *e = ctx;
    const char *k = e->path.key[1];
    (void)truncated;
    json_path_token(&e->path, t, s, n);
    if (t == JSON_STR && e->path.depth == 1 && (!strcmp(k, "error") || !strcmp(k, "Error")))
        fmt(e->text, sizeof e->text, "%.*s", (int)n, s);
    return 0;
}

int lc_check_status(const struct lc_response *r, unsigned want)
{
    if (r->status == want)
        return 0;
    struct error_field e = {0};
    struct json_parser jp;
    char scratch[1024];
    json_init(&jp, scratch, sizeof scratch, error_cb, &e);
    int json = json_feed(&jp, (const uint8_t *)r->body, r->len) >= 0 &&
        json_feed(&jp, NULL, 0) == JSON_DONE && e.text[0];
    const char *body = r->body;
    size_t len = ascii_trim_space(&body, r->len);
    /* doLocalRequestNiceError: errorMessageFromBody behind AccessDeniedError and
     * PreconditionsFailedError, else bestError. */
    const char *prefix = NULL;
    if (r->status == 403) {
        cli_mark_access_denied();
        prefix = "Access denied: ";
    } else if (r->status == 412) {
        prefix = "Preconditions failed: ";
    }
    if (json)
        return cli_fail("%s%s", prefix ? prefix : "", e.text);
    if (prefix)
        return cli_fail("%s%.*s", prefix, (int)len, body);
    return cli_fail("%u %s: %.*s", r->status, http1_reason(r->status), (int)len, body);
}

/* lc_stream's parser and the error body it collects. */
struct stream {
    struct http1 parser;
    struct lc_sink *sink;
    unsigned want;
    struct body_sink error;
};
static int stream_header(void *ctx, const char *name, const char *value)
{
    struct stream *s = ctx;
    return s->sink->header(s->sink->ctx, name, value);
}
static int stream_body(void *ctx, const uint8_t *p, size_t n)
{
    struct stream *s = ctx;
    if (s->parser.status != s->want)
        return collect(&s->error, p, n);
    return s->sink->body ? s->sink->body(s->sink->ctx, p, n) : 0;
}
int lc_stream(const struct lc_request *q, unsigned want, struct lc_sink *sink)
{
    char error[2048];
    struct stream s = {.sink = sink, .want = want, .error = {error, 0, sizeof error - 1}};
    http1_init(&s.parser, sink->header ? stream_header : NULL, stream_body, &s);
    sink->status = 0;
    if (lc_exchange(q, &s.parser) != CLI_LC_OK)
        return 1;
    sink->status = s.parser.status;
    error[s.error.len] = 0;
    const struct lc_response r = {s.parser.status, s.error.len, error};
    return sink->check_status ? sink->check_status(&r, want) : lc_check_status(&r, want);
}

static int feed_json(void *ctx, const uint8_t *data, size_t n)
{
    (void)json_feed(ctx, data, n);
    return 0;
}

int lc_get_json(const char *path, struct json_parser *parser)
{
    const struct lc_request q = {.method = "GET", .path = path};
    struct lc_sink sink = {.body = feed_json, .ctx = parser};
    if (lc_stream(&q, 200, &sink))
        return 1;
    return json_feed(parser, NULL, 0) == JSON_DONE ? 0 : cli_fail("invalid JSON from %s", path);
}

int lc_get_into(const char *path, char *buffer, size_t cap, struct lc_response *r)
{
    if (!cap)
        return cli_fail("response buffer is empty");
    const struct lc_request q = {.method = "GET", .path = path};
    struct body_sink sink = {buffer, 0, cap - 1};
    return fetch(&q, &sink, r) != CLI_LC_OK || lc_check_status(r, 200);
}

int lc_expect(const struct lc_request *q, unsigned want, struct lc_response *r)
{
    return lc_send(q, r) != CLI_LC_OK || lc_check_status(r, want);
}
int lc_post(const char *path, const void *body, size_t n, unsigned want, struct lc_response *r)
{
    const struct lc_request q = {
        .method = "POST", .path = path, .body = body, .length = (int64_t)n};
    return lc_expect(&q, want, r);
}
int lc_get(const char *path, struct lc_response *r)
{
    const struct lc_request q = {.method = "GET", .path = path};
    return lc_expect(&q, 200, r);
}
enum lc_result lc_ping_call(const char *path, int64_t timeout_ns, struct lc_response *r)
{
    *r = (struct lc_response){0};
    const struct lc_request q = {
        .method = "POST", .path = path, .deadline = lc_deadline(timeout_ns > 0 ? timeout_ns : 1)};
    enum lc_result rc = lc_send(&q, r);
    if (rc == CLI_LC_DEADLINE)
        return rc;
    if (rc == CLI_LC_OK && !lc_check_status(r, 200))
        return CLI_LC_OK;
    cli_fail("error %s: ", cli_error_text());
    return CLI_LC_FAILED;
}

/* Read a LocalAPI stream of newline-delimited JSON, such as the IPN bus, for a caller that
 * decides between waits whether to keep watching; the stream is closed on every path. */
#include "cli/cli_watch.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_poll.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* An open watch: its socket, parser and the line being collected. */
struct watch_state {
    const struct cli_watch *w;
    int fd;
    struct http1 p;
    size_t len, cap;
    char *buf;
};

static int watch_body(void *ctx, const uint8_t *p, size_t n)
{
    struct watch_state *s = ctx;
    if (s->p.status != 200) {
        if (s->w->path && s->p.status == 403) {
            size_t room = s->cap - s->len;
            size_t copy = n < room ? n : room;
            memcpy(s->buf + s->len, p, copy);
            s->len += copy;
        }
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        if (p[i] == '\n') {
            if (s->len <= s->cap)
                s->w->line(s->w->ctx, s->buf, s->len);
            s->len = 0;
            continue;
        }
        if (s->len >= s->cap) {
            if (!s->w->skip_oversized)
                return -1;
            s->len = s->cap + 1;
            continue;
        }
        s->buf[s->len++] = (char)p[i];
    }
    return 0;
}

/* One wait, until data, until (an lc_deadline; 0: none) or the watch's deadline, delivering
 * complete lines. CLI_LC_OK when it read data or until passed; CLI_LC_DEADLINE when the watch's
 * deadline did; CLI_LC_FAILED, closing the socket, when the stream ended or failed. */
static enum lc_result watch_wait(struct watch_state *s, int64_t until)
{
    int64_t deadline = s->w->deadline;
    if (until && (!deadline || until < deadline))
        deadline = until;
    struct pollfd p = {s->fd, POLLIN, 0};
    int ready = poll(&p, 1, lc_wait_ms(deadline, -1));
    if (ready < 0 && errno == EINTR) {
        close(s->fd);
        s->fd = -1;
        cli_fail("interrupted");
        return CLI_LC_FAILED;
    }
    if (ready == 0)
        return lc_expired(s->w->deadline) ? CLI_LC_DEADLINE : CLI_LC_OK;
    uint8_t buf[4096];
    ssize_t n = ready < 0 ? -1 : read(s->fd, buf, sizeof buf);
    size_t used;
    if (n <= 0 || http1_feed(&s->p, buf, (size_t)n, &used) != HTTP1_MORE) {
        close(s->fd);
        s->fd = -1;
        /* The reference's json.Decoder has no limit; past ours the stream ends, as at EOF. */
        cli_fail(s->len >= s->cap ? "line too long" : "EOF");
        return CLI_LC_FAILED;
    }
    return CLI_LC_OK;
}

/* Opens the stream and reads its status: 0 with the socket open on 200, else cli_fail's 1
 * with the socket closed. */
static int watch_open(struct watch_state *s)
{
    char watch[80];
    const char *path = s->w->path;
    if (!path) {
        fmt(watch, sizeof watch, "/localapi/v0/watch-ipn-bus?mask=%llu",
            (unsigned long long)s->w->mask);
        path = watch;
    }
    const struct lc_request q = {.method = "GET", .path = path, .deadline = s->w->deadline};
    if (lc_open(&q, &s->fd) != CLI_LC_OK)
        return 1;
    http1_init(&s->p, NULL, watch_body, s);
    while (!s->p.status) {
        enum lc_result rc = watch_wait(s, 0);
        if (rc == CLI_LC_DEADLINE) {
            close(s->fd);
            return cli_fail("context deadline exceeded");
        }
        if (rc == CLI_LC_FAILED && (!s->p.status || s->p.status == 200))
            return 1;
    }
    if (s->p.status == 200)
        return 0;
    if (s->w->path && s->p.status == 403) {
        while (s->fd >= 0 && watch_wait(s, 0) == CLI_LC_OK) {
        }
        const struct lc_response r = {.status = 403, .body = s->buf, .len = s->len};
        return lc_check_status(&r, 200);
    }
    if (s->fd >= 0)
        close(s->fd);
    return cli_fail("%u %s", s->p.status, http1_reason(s->p.status)); /* errors.New(res.Status) */
}

enum lc_result cli_watch(const struct cli_watch *w)
{
    char line[CLI_WATCH_LINE_MAX];
    struct watch_state s;
    s.w = w;
    s.len = 0;
    s.buf = w->line_buffer ? w->line_buffer : line;
    s.cap = w->line_buffer ? CLI_RESPONSE_MAX : sizeof line;
    if (watch_open(&s))
        return CLI_LC_FAILED;
    for (;;) {
        int64_t until = w->next(w->ctx);
        enum lc_result rc = until == CLI_WATCH_STOP ? CLI_LC_OK : CLI_LC_DEADLINE;
        if (rc == CLI_LC_OK || lc_expired(w->deadline)) {
            close(s.fd);
            return rc;
        }
        if (watch_wait(&s, until) == CLI_LC_FAILED)
            return CLI_LC_FAILED;
    }
}

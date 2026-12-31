#define _GNU_SOURCE
/* Stream LocalAPI file requests and responses without collecting file contents. */
#include "cli/cli_file.h"
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "cli/cli.h"
#include "cli/cli_file_progress.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_poll.h"
#include "proto/http1.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

int cli_file_escape(char out[CLI_FILE_ESCAPED_MAX], const char *name)
{
    size_t used = 0;
    for (; *name; name++) {
        unsigned char c = (unsigned char)*name;
        int plain = ascii_is_alnum(c) || strchr("-_.~$&+:=@", c);
        if (used + (plain ? 1u : 3u) >= CLI_FILE_ESCAPED_MAX)
            return -1;
        if (plain)
            out[used++] = (char)c;
        else {
            out[used++] = '%';
            out[used++] = hex_upper[c >> 4];
            out[used++] = hex_upper[c & 15];
        }
    }
    out[used] = 0;
    return 0;
}

struct file_sink {
    struct http1 parser;
    int fd, write_error;
    bool target_failed;
    cli_file_open *open_file;
    void *ctx;
    size_t used;
    char error[1024];
};
static int sink_headers(void *ctx)
{
    struct file_sink *s = ctx;
    if (s->parser.status != 200 || !s->open_file)
        return 0;
    if (!s->parser.has_length || s->parser.remaining > INT64_MAX)
        return -1;
    s->fd = s->open_file(s->ctx, (int64_t)s->parser.remaining);
    s->target_failed = s->fd < 0;
    return s->target_failed ? -1 : 0;
}
static int sink_body(void *ctx, const uint8_t *p, size_t n)
{
    struct file_sink *s = ctx;
    if (s->parser.status == 200) {
        if (s->fd < 0 || !write_all(s->fd, p, n))
            return 0;
        s->write_error = errno;
        return -1;
    }
    size_t room = sizeof s->error - s->used - 1;
    if (n > room)
        n = room;
    memcpy(s->error + s->used, p, n);
    s->used += n;
    s->error[s->used] = 0;
    return 0;
}
static const struct http1_header close_header = {"Connection", "close"};

static int get_error(struct file_sink *s)
{
    const struct lc_response r = {s->parser.status, s->used, s->error};
    if (r.status == 403 || r.status == 412)
        return lc_check_status(&r, 200);
    if (!s->parser.has_length && r.status != 204 && r.status != 304)
        return cli_fail("unexpected chunking");
    return cli_fail("HTTP %u %s: %s", r.status, http1_reason(r.status), s->error);
}

static int open_error(const char *name)
{
    char quoted[1024];
    flag_quote(quoted, sizeof quoted, name);
    return cli_fail("opening inbox file %s: %s", quoted, cli_error_text());
}

int cli_file_download(const char *path, const char *name, const char *dest,
                      cli_file_open *open_file, void *ctx)
{
    int fd;
    const struct lc_request q = {
        .method = "GET", .path = path, .headers = &close_header, .count = 1};
    if (lc_open(&q, &fd) != CLI_LC_OK)
        return open_error(name);
    struct file_sink sink = {.fd = -1, .open_file = open_file, .ctx = ctx};
    http1_init(&sink.parser, NULL, sink_body, &sink);
    sink.parser.headers_done = sink_headers;
    enum lc_result rc = lc_read(fd, &sink.parser);
    if (sink.fd >= 0) {
        int close_error = close(sink.fd) ? errno : 0;
        if (rc != CLI_LC_OK)
            return cli_fail("failed to write %s: %s", dest,
                            sink.write_error ? go_errno_text(sink.write_error) : "unexpected EOF");
        return close_error ? cli_fail("close %s: %s", dest, go_errno_text(close_error)) : 0;
    }
    if (sink.target_failed)
        return 1; /* open_file supplied the error */
    if (sink.parser.status)
        get_error(&sink);
    else
        cli_fail("Get \"http://local-tailscaled.sock%s\": EOF", path);
    return open_error(name);
}

int cli_file_delete(const char *path)
{
    const struct lc_request q = {
        .method = "DELETE", .path = path, .headers = &close_header, .count = 1};
    struct lc_sink sink = {0};
    return lc_stream(&q, 204, &sink);
}

struct upload {
    int fd;
    struct cli_file_progress *progress;
};

static int upload_wait(struct upload *u, int source, short events, int64_t deadline)
{
    struct pollfd io[] = {{u->fd, POLLIN | events, 0}, {source, POLLIN, 0}};
    if (cli_file_poll(u->progress, io, 2, deadline))
        return -1;
    if (io[0].revents & (POLLIN | POLLERR | POLLHUP)) {
        errno = EPIPE;
        return -1; /* peer rejected the upload; read its response */
    }
    return 0;
}

static int put_write(void *ctx, const uint8_t *p, size_t n)
{
    struct upload *u = ctx;
    while (n) {
        ssize_t w = send(u->fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && errno == EAGAIN && !upload_wait(u, -1, POLLOUT, 0))
            continue;
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int slow_push_wait(struct upload *u, int64_t start, int64_t count)
{
    enum {
        SLOW_BURST = 4096,
        SLOW_RATE = 1024
    };
    int64_t extra = count - SLOW_BURST;
    if (extra <= 0 || extra > (INT64_MAX - start) / 1000000000)
        return 0;
    return upload_wait(u, -1, 0, start + extra * 1000000000 / SLOW_RATE);
}

static int upload_body(struct upload *u, const struct cli_file_source *source, int64_t length,
                       int64_t *count)
{
    for (size_t offset = 0; offset < source->prefix_len;) {
        size_t n = source->prefix_len - offset;
        if (n > 4096)
            n = 4096;
        if (http1_write_chunk(put_write, u, source->prefix + offset, n))
            return -1;
        offset += n;
        *count += (int64_t)n;
    }
    int64_t start = source->slow ? lc_now() : 0;
    uint8_t buffer[4096];
    int64_t remaining = source->size;
    while (remaining) {
        size_t cap = sizeof buffer;
        if (remaining > 0 && (uint64_t)remaining < cap)
            cap = (size_t)remaining;
        if (upload_wait(u, source->fd, 0, 0))
            return -1;
        ssize_t got = read(source->fd, buffer, cap);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return -1;
        if (!got && remaining > 0) {
            errno = EIO;
            return -1;
        }
        if (!got)
            break;
        if (source->slow && slow_push_wait(u, start, *count + got))
            return -1;
        if (length < 0 ? http1_write_chunk(put_write, u, buffer, (size_t)got)
                       : put_write(u, buffer, (size_t)got))
            return -1;
        *count += got;
        if (remaining > 0)
            remaining -= got;
    }
    return length < 0 ? http1_write_chunk(put_write, u, NULL, 0) : 0;
}

static int read_put_response(struct upload *u, struct http1 *parser)
{
    int state = HTTP1_MORE;
    do {
        struct pollfd io = {u->fd, POLLIN, 0};
        if (cli_file_poll(u->progress, &io, 1, 0))
            return HTTP1_ERROR;
        uint8_t buffer[4096];
        ssize_t n = read(u->fd, buffer, sizeof buffer);
        if (n < 0 && errno == EINTR)
            continue;
        size_t used;
        state = http1_feed(parser, buffer, n > 0 ? (size_t)n : 0, &used);
        if (n <= 0)
            break;
    } while (state == HTTP1_MORE);
    return state;
}

static int put_error(struct file_sink *s)
{
    const struct lc_response r = {s->parser.status, s->used, s->error};
    if (r.status == 403 || r.status == 412)
        return lc_check_status(&r, 200);
    struct cli_json_view body = lc_json(&r);
    char message[1024];
    cli_json_text(body, "Error", message, sizeof message);
    if (!*message)
        cli_json_text(body, "error", message, sizeof message);
    if (*message)
        return cli_fail("%s", message);
    return cli_fail("%u %s: %s", r.status, http1_reason(r.status), s->error);
}

int cli_file_put(const char *path, const struct cli_file_source *source,
                 struct cli_file_progress *progress, int64_t *count)
{
    int64_t length = source->size ? source->size : -1;
    const struct lc_request q = {
        .method = "PUT", .path = path, .headers = &close_header, .count = 1, .length = length};
    int fd;
    if (lc_open(&q, &fd) != CLI_LC_OK)
        return 1;
    struct upload upload = {.fd = fd, .progress = progress};
    int failed = upload_body(&upload, source, length, count);
    int error = errno;
    if (failed)
        (void)shutdown(fd, SHUT_WR); /* a daemon can reject an upload before reading its body */
    struct file_sink sink = {.fd = -1};
    http1_init(&sink.parser, NULL, sink_body, &sink);
    int state = read_put_response(&upload, &sink.parser);
    close(fd);
    if (sink.parser.status && sink.parser.status != 200)
        return put_error(&sink);
    if (state == HTTP1_DONE)
        return 0;
    if (failed)
        return cli_fail("Put \"http://local-tailscaled.sock%s\": %s", path, go_errno_text(error));
    return cli_fail("Put \"http://local-tailscaled.sock%s\": EOF", path);
}

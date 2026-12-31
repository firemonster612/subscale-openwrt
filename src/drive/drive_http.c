/* Frame Taildrive requests, stream uploads and dispatch a WebDAV operation. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/lit.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include "drive/drive_lock_xml.h"
#include "drive/drive_prop_xml.h"
#include "drive/drive_xml_in.h"
#include "proto/http1.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const drive_headers[DRIVE_HEADER_COUNT] = {
    [DRIVE_METHOD] = ":method",
    [DRIVE_TARGET] = ":path",
    [DRIVE_HOST] = "host",
    [DRIVE_CONNECTION] = "connection",
    [DRIVE_EXPECT] = "expect",
    [DRIVE_DESTINATION] = "destination",
    [DRIVE_DEPTH] = "depth",
    [DRIVE_OVERWRITE] = "overwrite",
    [DRIVE_IF] = "if",
    [DRIVE_PROXY] = "x-subscale-drive-proxy",
    [DRIVE_TIMEOUT] = "timeout",
    [DRIVE_LOCK_TOKEN] = "lock-token",
    [DRIVE_RANGE] = "range",
    [DRIVE_IF_MATCH] = "if-match",
    [DRIVE_IF_NONE_MATCH] = "if-none-match",
    [DRIVE_IF_RANGE] = "if-range",
    [DRIVE_IF_MODIFIED] = "if-modified-since",
    [DRIVE_IF_UNMODIFIED] = "if-unmodified-since",
};

const char *drive_header(const struct drive_request *r, enum drive_header h)
{
    return r->headers[h] ? r->head + r->headers[h] - 1 : "";
}

static int header(void *ctx, const char *name, const char *value)
{
    struct drive_request *r = ctx;
    if (r->routed)
        return 0;
    for (unsigned h = 0; h < DRIVE_HEADER_COUNT; h++) {
        if (r->headers[h] || strcmp(name, drive_headers[h]) != 0)
            continue;
        size_t n = strlen(value) + 1;
        if (r->parser.cut || n > sizeof r->head - r->head_used)
            return -1;
        r->headers[h] = (uint16_t)(r->head_used + 1);
        memcpy(r->head + r->head_used, value, n);
        r->head_used += n;
        return 0;
    }
    return 0;
}

static unsigned open_put(struct drive_request *r)
{
    unsigned status = drive_lock_request(r, r->relative, NULL);
    if (status)
        return status;
    drive_resolve_disk(r->root, r->relative, r->disk);
    r->put_fd = open(r->disk, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NONBLOCK, 0666);
    return r->put_fd < 0 ? 404 : 0;
}

static enum drive_body_sink body_sink(const char *method)
{
    if (!strcmp(method, "PUT"))
        return DRIVE_BODY_FILE;
    if (!strcmp(method, "PROPFIND") || !strcmp(method, "PROPPATCH"))
        return DRIVE_BODY_PROPERTIES;
    if (!strcmp(method, "LOCK"))
        return DRIVE_BODY_LOCK;
    return DRIVE_BODY_DISCARD;
}

static unsigned prepare_body(struct drive_request *r, const char *method)
{
    switch (body_sink(method)) {
    case DRIVE_BODY_FILE:
        r->sink = DRIVE_BODY_FILE;
        return open_put(r);
    case DRIVE_BODY_PROPERTIES: {
        enum drive_prop_kind kind =
            !strcmp(method, "PROPPATCH") ? DRIVE_PROP_PATCH : DRIVE_PROP_NAMED;
        unsigned status = drive_prop_prepare(r, kind);
        if (!status)
            r->sink = DRIVE_BODY_PROPERTIES;
        return status;
    }
    case DRIVE_BODY_LOCK: {
        unsigned status = drive_lock_prepare(r);
        if (!status)
            r->sink = DRIVE_BODY_LOCK;
        return status;
    }
    case DRIVE_BODY_DISCARD:
        return 0;
    }
    return 0;
}

static int headers_done(void *ctx)
{
    struct drive_request *r = ctx;
    const char *conn = drive_header(r, DRIVE_CONNECTION);
    const char *method = drive_header(r, DRIVE_METHOD);
    const char *expect = drive_header(r, DRIVE_EXPECT);
    int body = r->parser.remaining != 0 || r->parser.chunked;
    r->close = http1_header_token(conn, "close") ||
        (!r->parser.minor && !http1_header_token(conn, "keep-alive"));
    if (r->parser.minor && !r->headers[DRIVE_HOST])
        return -1;
    r->routed = 1;
    r->fixed_body = r->parser.remaining != 0;
    if (*expect && strcasecmp(expect, "100-continue") != 0) {
        r->status = 417;
        return -1;
    }
    if (!strcmp(method, "OPTIONS") && !strcmp(drive_header(r, DRIVE_TARGET), "*"))
        return (r->early = body) ? -1 : 0;
    r->status = drive_route(r);
    if (!r->status)
        r->status = prepare_body(r, method);
    if (!body)
        return 0;
    if (r->status || (r->sink == DRIVE_BODY_DISCARD && *expect)) {
        r->early = 1;
        return -1;
    }
    if (*expect && r->parser.minor)
        return drive_send(r, LIT("HTTP/1.1 100 Continue\r\n\r\n"));
    return 0;
}

static struct drive_xml_in *xml_body(struct drive_request *r)
{
    return r->sink == DRIVE_BODY_LOCK ? &r->work->lock.input : &r->work->find.props.input;
}

static int body(void *ctx, const uint8_t *data, size_t len)
{
    struct drive_request *r = ctx;
    switch (r->sink) {
    case DRIVE_BODY_FILE:
        return write_all(r->put_fd, data, len);
    case DRIVE_BODY_PROPERTIES:
    case DRIVE_BODY_LOCK:
        if (!drive_xml_in_feed(xml_body(r), data, len))
            return 0;
        r->status = 400;
        return -1;
    case DRIVE_BODY_DISCARD:
        return 0;
    }
    return -1;
}

static int options(struct drive_request *r)
{
    if (!r->root)
        return drive_text(r, 200, "");
    struct stat st;
    const char *allow = "OPTIONS, LOCK, PUT, MKCOL";
    drive_resolve_disk(r->root, r->relative, r->disk);
    if (!stat(r->disk, &st))
        allow = S_ISDIR(st.st_mode)
            ? "OPTIONS, LOCK, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, PROPFIND"
            : "OPTIONS, LOCK, GET, HEAD, POST, DELETE, PROPPATCH, COPY, MOVE, UNLOCK, "
              "PROPFIND, PUT";
    const struct http1_header h[] = {{"Allow", allow}, {"Dav", "1, 2"}, {"Ms-Author-Via", "DAV"}};
    return drive_reply(r, 200, h, sizeof h / sizeof *h, 0);
}

static int respond(struct drive_request *r, int parsed)
{
    const char *method = drive_header(r, DRIVE_METHOD);
    if (!r->routed) {
        unsigned status = r->parser.headers > DRIVE_HEAD_MAX ? 431 : 400;
        return drive_text(
            r, status, status == 431 ? "431 Request Header Fields Too Large" : "400 Bad Request");
    }
    if (r->status == 417)
        return drive_text(r, 417, "");
    if (r->status)
        return r->root && r->status != 414 ? drive_dav_status(r, r->status)
                                           : drive_text(r, r->status, "");
    switch (r->sink) {
    case DRIVE_BODY_FILE:
        return parsed == HTTP1_DONE ? drive_put_response(r) : drive_dav_status(r, 405);
    case DRIVE_BODY_PROPERTIES:
        return parsed == HTTP1_DONE ? drive_prop_response(r) : drive_dav_status(r, 400);
    case DRIVE_BODY_LOCK:
        return parsed == HTTP1_DONE ? drive_lock_response(r) : drive_dav_status(r, 400);
    case DRIVE_BODY_DISCARD:
        break;
    }
    if (parsed != HTTP1_DONE && !r->early)
        return drive_text(r, 400, "400 Bad Request");
    if (!strcmp(method, "OPTIONS"))
        return options(r);
    if (!strcmp(method, "GET") || !strcmp(method, "HEAD") || !strcmp(method, "POST"))
        return drive_file_response(r);
    if (!strcmp(method, "DELETE"))
        return drive_dav_status(r, drive_delete(r));
    if (!strcmp(method, "MKCOL"))
        return drive_dav_status(r, drive_mkcol(r));
    if (!strcmp(method, "COPY") || !strcmp(method, "MOVE"))
        return drive_dav_status(r, drive_copy_move(r));
    if (!strcmp(method, "UNLOCK"))
        return drive_unlock_response(r);
    return drive_dav_status(r, 400);
}

static void init_request(struct drive_worker *w)
{
    struct drive_request *r = &w->request;
    http1_init_request(&r->parser, header, body, r);
    r->parser.minor = 1;
    r->parser.line_buffer = w->line;
    r->parser.line_cap = sizeof w->line;
    r->parser.headers_max = DRIVE_HEAD_MAX;
    r->parser.headers_done = headers_done;
    r->head_used = 0;
    memset(r->headers, 0, sizeof r->headers);
    r->root = r->relative = NULL;
    r->status = 0;
    r->close = r->routed = r->early = r->fixed_body = 0;
    r->sink = DRIVE_BODY_DISCARD;
    r->share = 0;
    r->temp_locks[0] = r->temp_locks[1] = NULL;
    r->held_locks[0] = r->held_locks[1] = NULL;
    r->put_fd = -1;
}

static ssize_t receive(int fd, uint8_t buf[DRIVE_IO_CAP])
{
    ssize_t n;
    do {
        n = read(fd, buf, DRIVE_IO_CAP);
    } while (n < 0 && errno == EINTR);
    return n;
}

int drive_connection(struct drive_worker *w, int fd, const struct drive_shares *shares)
{
    struct drive_request *r = &w->request;
    r->fd = fd;
    r->shares = shares;
    r->work = &w->work;
    r->scratch = w->line;
    size_t at = 0, end = 0;
    for (;;) {
        init_request(w);
        int rc = HTTP1_MORE;
        while (rc == HTTP1_MORE) {
            if (at == end) {
                ssize_t n = receive(fd, w->receive);
                if (n <= 0) {
                    rc = HTTP1_ERROR;
                    break;
                }
                at = 0;
                end = (size_t)n;
            }
            size_t used;
            rc = http1_feed(&r->parser, w->receive + at, end - at, &used);
            at += used;
        }
        if (!r->parser.headers)
            return 0;
        r->close |= rc != HTTP1_DONE;
        int sent = respond(r, rc);
        switch (r->sink) {
        case DRIVE_BODY_FILE:
            if (r->put_fd >= 0)
                close(r->put_fd);
            break;
        case DRIVE_BODY_PROPERTIES:
        case DRIVE_BODY_LOCK:
            drive_xml_in_close(xml_body(r));
            break;
        case DRIVE_BODY_DISCARD:
            break;
        }
        drive_unlock_request(r);
        if (r->close || sent)
            return 0;
        if (at == end)
            return 1;
    }
}

/* Write length-delimited HTTP responses and the fork's standard WebDAV bodies. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "drive/drive_internal.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

enum {
    DRIVE_RESPONSE_HEADERS = 9,
    DRIVE_RESPONSE_CAP = 1024
};

int drive_send(struct drive_request *r, const void *data, size_t len)
{
    const char *p = data;
    while (len) {
        ssize_t n = send(r->fd, p, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int drive_reply(struct drive_request *r, unsigned status, const struct http1_header *headers,
                size_t n, uint64_t length)
{
    struct http1_header h[DRIVE_RESPONSE_HEADERS];
    size_t count = 0;
    for (size_t i = 0; i < n; i++)
        if (headers[i].value && *headers[i].value)
            h[count++] = headers[i];
    char date[30], content_length[21];
    if (!http_date_format(date, time(NULL)))
        h[count++] = (struct http1_header){"Date", date};
    if (length == DRIVE_STREAM_LENGTH) {
        if (r->parser.minor)
            h[count++] = (struct http1_header){"Transfer-Encoding", "chunked"};
        else
            r->close = 1;
    } else if (status != 204 && status != 304) {
        fmt(content_length, sizeof content_length, "%llu", (unsigned long long)length);
        h[count++] = (struct http1_header){"Content-Length", content_length};
    }
    if (r->close)
        h[count++] = (struct http1_header){"Connection", "close"};
    else if (!r->parser.minor)
        h[count++] = (struct http1_header){"Connection", "keep-alive"};
    char out[DRIVE_RESPONSE_CAP];
    size_t len = http1_response_head_version(out, sizeof out, r->parser.minor, status, h, count);
    return len ? drive_send(r, out, len) : -1;
}

int drive_text(struct drive_request *r, unsigned status, const char *body)
{
    size_t len = strlen(body);
    const struct http1_header h = {"Content-Type", len ? "text/plain; charset=utf-8" : NULL};
    int rc = drive_reply(r, status, &h, 1, len);
    if (rc || !strcmp(drive_header(r, DRIVE_METHOD), "HEAD"))
        return rc;
    return drive_send(r, body, len);
}

int drive_dav_status(struct drive_request *r, unsigned status)
{
    return drive_text(r, status, status == 204 ? "" : http1_reason(status));
}

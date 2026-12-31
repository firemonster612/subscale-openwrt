/* Adapt shared ServeContent planning to Taildrive's file ETags and blocking sends.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include "proto/http_date.h"
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

void drive_etag(char out[DRIVE_ETAG_CAP], const struct stat *st)
{
    uint64_t ns = (uint64_t)st->st_mtim.tv_sec * 1000000000 + (uint64_t)st->st_mtim.tv_nsec;
    int negative = (ns >> 63) != 0;
    fmt(out, DRIVE_ETAG_CAP, "\"%s%llx%llx\"", negative ? "-" : "",
        (unsigned long long)(negative ? 0 - ns : ns), (unsigned long long)st->st_size);
}

int drive_put_response(struct drive_request *r)
{
    struct stat st;
    int rc = fstat(r->put_fd, &st);
    int closed = close(r->put_fd);
    r->put_fd = -1;
    drive_unlock_request(r);
    if (rc || closed)
        return drive_dav_status(r, 405);
    char tag[DRIVE_ETAG_CAP], date[30] = "";
    drive_etag(tag, &st);
    /* The Tailscale WebDAV fork formats PUT's local wall time with a literal GMT suffix. */
    int64_t sec = st.st_mtime;
    http_date_format(date, sec + fmt_time_local_offset(sec));
    const struct http1_header h[] = {
        {"Etag", tag}, {"Last-Modified", date}, {"Content-Type", "text/plain; charset=utf-8"}};
    int sent = drive_reply(r, 201, h, 3, sizeof "Created" - 1);
    return sent ? sent : drive_send(r, "Created", sizeof "Created" - 1);
}

static int range_error(struct drive_request *r, const struct httpfile_plan *plan)
{
    const struct http1_header h[] = {{"Content-Type", "text/plain; charset=utf-8"},
                                     {"Content-Range", plan->content_range},
                                     {"X-Content-Type-Options", "nosniff"}};
    size_t n = strlen(plan->error_body);
    int rc = drive_reply(r, plan->status, h, 3, n);
    if (rc || !strcmp(drive_header(r, DRIVE_METHOD), "HEAD"))
        return rc;
    return drive_send(r, plan->error_body, n);
}

static int send_body(struct drive_request *r, int fd, struct httpfile_body *body)
{
    ssize_t n;
    while ((n = httpfile_body_next(body, fd, r->scratch, DRIVE_IO_CAP)) > 0)
        if (drive_send(r, r->scratch, (size_t)n))
            return -1;
    return n < 0 ? -1 : 0;
}

static int file_response(struct drive_request *r, int fd, const struct stat *st)
{
    char tag[DRIVE_ETAG_CAP], date[30] = "";
    drive_etag(tag, st);
    if (st->st_mtime || st->st_mtim.tv_nsec)
        http_date_format(date, st->st_mtime);
    const struct httpfile_request request = {
        .method = drive_header(r, DRIVE_METHOD),
        .range = drive_header(r, DRIVE_RANGE),
        .modified = drive_header(r, DRIVE_IF_MODIFIED),
        .unmodified = drive_header(r, DRIVE_IF_UNMODIFIED),
        .ifrange = drive_header(r, DRIVE_IF_RANGE),
        .ifmatch = drive_header(r, DRIVE_IF_MATCH),
        .ifnone = drive_header(r, DRIVE_IF_NONE_MATCH),
        .etag = tag,
    };
    struct httpfile_plan plan = httpfile_plan(&request, st->st_size, st->st_mtime);
    if (plan.status == 416)
        return range_error(r, &plan);
    const struct http1_header meta[] = {{"Etag", tag}, {"Last-Modified", date}};
    if (plan.status == 304 || plan.status == 412)
        return drive_reply(r, plan.status, meta, plan.status == 304 ? 1 : 2, 0);

    char mime[HTTPFILE_TYPE_MAX], multipart_type[HTTPFILE_MULTIPART_TYPE_MAX];
    const char *type = httpfile_type(r->relative, fd, mime);
    if (!type)
        type = "text/plain; charset=utf-8";
    struct httpfile_body body;
    uint64_t length = httpfile_body_start(&body, &plan, &type, multipart_type);
    const struct http1_header h[] = {meta[0],
                                     meta[1],
                                     {"Accept-Ranges", "bytes"},
                                     {"Content-Range", plan.content_range},
                                     {"Content-Type", type}};
    int rc = drive_reply(r, plan.status, h, 5, length);
    if (rc || !strcmp(request.method, "HEAD"))
        return rc;
    return send_body(r, fd, &body);
}

int drive_file_response(struct drive_request *r)
{
    drive_resolve_disk(r->root, r->relative, r->disk);
    int fd = open(r->disk, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return drive_dav_status(r, 404);
    struct stat st;
    int rc;
    if (fstat(fd, &st))
        rc = drive_dav_status(r, 404);
    else if (S_ISDIR(st.st_mode))
        rc = drive_dav_status(r, 405);
    else
        rc = file_response(r, fd, &st);
    close(fd);
    return rc;
}

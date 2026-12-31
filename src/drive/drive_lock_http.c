/* Serve WebDAV LOCK and UNLOCK requests and render active locks.
 * Copyright 2014 The Go Authors. All rights reserved.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/parse.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include "drive/drive_lock_xml.h"
#include "drive/drive_xml_in.h"
#include "drive/drive_xml_out.h"
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int parse_timeout(const char *header, int64_t *seconds)
{
    *seconds = DRIVE_LOCK_INFINITE;
    if (!*header)
        return 0;
    size_t len = ascii_trim_space(&header, strcspn(header, ","));
    if (IS_LIT(header, len, "Infinite"))
        return 0;
    const char prefix[] = "Second-";
    size_t prefix_len = sizeof prefix - 1;
    if (len <= prefix_len || memcmp(header, prefix, prefix_len) != 0)
        return -1;
    uint64_t n;
    if (parse_u64(header + prefix_len, len - prefix_len, 10, &n) || n > DRIVE_LOCK_TIMEOUT_MAX)
        return -1;
    *seconds = (int64_t)n;
    return 0;
}

unsigned drive_lock_prepare(struct drive_request *r)
{
    struct drive_lock_xml *p = &r->work->lock;
    if (parse_timeout(drive_header(r, DRIVE_TIMEOUT), &p->details.seconds) ||
        r->parser.remaining > DRIVE_XML_BODY_MAX || drive_lock_xml_begin(p))
        return 400;
    return 0;
}

static unsigned refresh(struct drive_request *r, uint64_t now, struct drive_lock_details *d)
{
    if (drive_if_refresh_token(&r->if_cursor, drive_header(r, DRIVE_IF), &d->token))
        return 400;
    return drive_lock_refresh(r->share, now, d);
}

static unsigned create(struct drive_request *r, uint64_t now, struct drive_lock_details *d)
{
    const char *depth = drive_header(r, DRIVE_DEPTH);
    d->zero_depth = !strcmp(depth, "0");
    if (*depth && !d->zero_depth && strcmp(depth, "infinity") != 0)
        return 400;
    fmt_copy(d->path, sizeof d->path, r->relative);
    unsigned status = drive_lock_create(r->share, now, d);
    if (status)
        return status;
    drive_resolve_disk(r->root, r->relative, r->disk);
    struct stat st;
    if (!stat(r->disk, &st))
        return 200;
    int fd = open(r->disk, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_NONBLOCK, 0666);
    if (fd < 0) {
        (void)drive_lock_remove(r->share, now, d->token);
        return 500;
    }
    close(fd);
    return 201;
}

static void write_activelock(struct drive_xml_out *out, const struct drive_lock_details *d)
{
    char text[32];
    drive_xml_out_write(out,
                        LIT("<D:activelock>\n"
                            "\t<D:locktype><D:write/></D:locktype>\n"
                            "\t<D:lockscope><D:exclusive/></D:lockscope>\n"
                            "\t<D:depth>"));
    if (d->zero_depth)
        drive_xml_out_write(out, LIT("0"));
    else
        drive_xml_out_write(out, LIT("infinity"));
    drive_xml_out_write(out, LIT("</D:depth>\n\t<D:owner>"));
    drive_xml_out_write(out, d->owner, strlen(d->owner));
    drive_xml_out_write(out, LIT("</D:owner>\n\t<D:timeout>Second-"));
    size_t len =
        fmt(text, sizeof text, "%llu", (unsigned long long)(d->seconds < 0 ? 0 : d->seconds));
    drive_xml_out_write(out, text, len);
    drive_xml_out_write(out, LIT("</D:timeout>\n\t<D:locktoken><D:href>"));
    len = fmt(text, sizeof text, "%llu", (unsigned long long)d->token);
    drive_xml_out_write(out, text, len);
    drive_xml_out_write(out, LIT("</D:href></D:locktoken>\n\t<D:lockroot><D:href>"));
    const char *share = drive_proxy_share(out->request);
    if (share) {
        drive_xml_out_write(out, LIT("/"));
        drive_xml_out_escape(out, share);
        if (*d->path != '/')
            drive_xml_out_write(out, LIT("/"));
    }
    if (strpbrk(d->path, "\"&'<>"))
        drive_xml_out_escape(out, d->path);
    else
        drive_xml_out_write(out, d->path, strlen(d->path));
    drive_xml_out_write(out, LIT("</D:href></D:lockroot>\n</D:activelock>"));
}

int drive_lock_response(struct drive_request *r)
{
    struct drive_lock_xml *p = &r->work->lock;
    unsigned status;
    int refreshing = drive_lock_xml_finish(p, &status);
    drive_xml_in_close(&p->input);
    if (status)
        return drive_dav_status(r, status);
    char token[sizeof "<18446744073709551615>"] = "";
    uint64_t now = loop_now_ns();
    if (!refreshing) {
        status = create(r, now, &p->details);
        if (status != 200 && status != 201)
            return drive_dav_status(r, status);
        fmt(token, sizeof token, "<%llu>", (unsigned long long)p->details.token);
    } else {
        status = refresh(r, now, &p->details);
        if (status)
            return drive_dav_status(r, status);
        status = 200;
    }
    const struct http1_header extra = {"Lock-Token", token};
    const struct drive_xml_head head = {
        .status = status,
        .root = "prop",
        .content_type = "application/xml; charset=utf-8",
        .declaration_suffix = "utf-8\"?>\n",
        .extra = refreshing ? NULL : &extra,
    };
    struct drive_xml_out out = {.request = r};
    drive_xml_out_begin(&out, &head);
    drive_xml_out_write(&out, LIT("<D:lockdiscovery>"));
    write_activelock(&out, &p->details);
    drive_xml_out_write(&out, LIT("</D:lockdiscovery>"));
    return drive_xml_out_finish(&out);
}

int drive_unlock_response(struct drive_request *r)
{
    const char *value = drive_header(r, DRIVE_LOCK_TOKEN);
    size_t len = strlen(value);
    if (len < 2 || *value != '<' || value[len - 1] != '>')
        return drive_dav_status(r, 400);
    uint64_t token = drive_lock_token(value + 1, len - 2);
    return drive_dav_status(r, drive_lock_remove(r->share, loop_now_ns(), token));
}

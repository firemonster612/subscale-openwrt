/* Read a file response's body: one byte range, or Go-compatible multipart/byteranges.
 * Copyright 2009 The Go Authors. All rights reserved. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/hex.h"
#include "base/random.h"
#include "httpfile/httpfile.h"
#include "httpfile/httpfile_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

static size_t part_head(const struct httpfile_body *b, unsigned part, char *out, size_t cap)
{
    if (part == b->ranges.count)
        return fmt(out, cap, "\r\n--%s--\r\n", b->boundary);
    char content_range[80];
    httpfile_content_range(content_range, sizeof content_range, &b->ranges.parts[part],
                           b->ranges.size);
    return fmt(out, cap, "%s--%s\r\nContent-Range: %s\r\nContent-Type: %s\r\n\r\n",
               part ? "\r\n" : "", b->boundary, content_range, b->type);
}

static uint64_t multipart_start(struct httpfile_body *b, const char *type,
                                char content_type[HTTPFILE_MULTIPART_TYPE_MAX])
{
    fmt_copy(b->type, sizeof b->type, type);
    uint8_t random[HTTPFILE_BOUNDARY_LEN / 2];
    random_bytes(random, sizeof random);
    hex_encode(b->boundary, random, sizeof random);
    b->boundary[HTTPFILE_BOUNDARY_LEN] = 0;
    fmt(content_type, HTTPFILE_MULTIPART_TYPE_MAX, "multipart/byteranges; boundary=%s",
        b->boundary);
    uint64_t length = part_head(b, b->ranges.count, NULL, 0);
    for (unsigned i = 0; i < b->ranges.count; i++)
        length += part_head(b, i, NULL, 0) + (uint64_t)b->ranges.parts[i].length;
    return length;
}

uint64_t httpfile_body_start(struct httpfile_body *b, const struct httpfile_plan *plan,
                             const char **type, char multipart_type[HTTPFILE_MULTIPART_TYPE_MAX])
{
    b->ranges = plan->ranges;
    b->multipart = plan->ranges.count > 1;
    if (b->multipart) {
        b->left = 0;
        b->next = 0;
        uint64_t length = multipart_start(b, *type, multipart_type);
        *type = multipart_type;
        return length;
    }
    /* A whole-file plan has no ranges, and its zeroed first part starts at 0. */
    b->ranges.parts[0].length = (int64_t)plan->length;
    b->left = (int64_t)plan->length;
    b->next = 1;
    return plan->length;
}

ssize_t httpfile_body_read(struct httpfile_body *b, httpfile_read_fn *read, void *ctx, char *out,
                           size_t cap)
{
    if (b->left) {
        const struct httpfile_range *range = &b->ranges.parts[b->next - 1];
        size_t n = (uint64_t)b->left < cap ? (size_t)b->left : cap;
        ssize_t got = read(ctx, out, n, range->start + range->length - b->left);
        if (got <= 0)
            return -1;
        b->left -= got;
        return got;
    }
    if (!b->multipart || b->next > b->ranges.count)
        return 0;
    size_t n = part_head(b, b->next, out, cap);
    if (n >= cap)
        return -1;
    if (b->next < b->ranges.count)
        b->left = b->ranges.parts[b->next].length;
    b->next++;
    return (ssize_t)n;
}

static ssize_t read_file(void *ctx, char *out, size_t cap, int64_t offset)
{
    return pread(*(const int *)ctx, out, cap, (off_t)offset);
}

ssize_t httpfile_body_next(struct httpfile_body *b, int fd, char *out, size_t cap)
{
    return httpfile_body_read(b, read_file, &fd, out, cap);
}

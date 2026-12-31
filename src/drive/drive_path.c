/* Decode and route Taildrive URLs, then resolve names within the selected share.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "crypto/crypto.h"
#include "drive/drive_internal.h"
#include <fcntl.h>
#include <stddef.h>
#include <string.h>

static unsigned decode(char out[DRIVE_PATH_MAX + 1], const char *p, const char *end)
{
    size_t n = 0;
    while (p < end) {
        unsigned char c = (unsigned char)*p++;
        if (c == '%') {
            if (end - p < 2)
                return 400;
            int hi = hex_digit(p[0]), lo = hex_digit(p[1]);
            if (hi < 0 || lo < 0)
                return 400;
            c = (unsigned char)(hi * 16 + lo);
            p += 2;
            if (!c)
                return 404;
        }
        if (n == DRIVE_PATH_MAX)
            return 414;
        out[n++] = (char)c;
    }
    out[n] = 0;
    return 0;
}

/* path.Clean on a rooted URL; the output always begins with '/'. */
static void clean(char *path)
{
    char *out = path + 1;
    for (const char *part = path + (*path == '/'); *part;) {
        size_t n = strcspn(part, "/");
        if (IS_LIT(part, n, "..")) {
            while (out > path + 1) {
                out--;
                if (*out == '/')
                    break;
            }
            if (out == path)
                out++;
        } else if (n && !IS_LIT(part, n, ".")) {
            if (out > path + 1)
                *out++ = '/';
            memmove(out, part, n);
            out += n;
        }
        part += n;
        if (*part)
            part++;
    }
    path[0] = '/';
    *out = 0;
}

size_t drive_root_length(const char *root)
{
    return *root ? strlen(root) : 1;
}

static int disk_path(const char *root, const char *relative, char out[DRIVE_DISK_CAP])
{
    if (!*root)
        root = ".";
    if (!strcmp(relative, "/"))
        relative = "";
    return fmt(out, DRIVE_DISK_CAP, "%s%s", root, relative) < DRIVE_DISK_CAP ? 0 : -1;
}

void drive_resolve_disk(const char *root, const char *relative, char disk[DRIVE_DISK_CAP])
{
    if (!disk_path(root, relative, disk))
        drive_resolve_path(AT_FDCWD, disk, drive_root_length(root), DRIVE_DISK_CAP);
}

/* Go accepts absolute-form HTTP request targets as well as origin-form. */
static const char *request_path(const char *target)
{
    if (*target == '/')
        return target;
    const char *scheme = strstr(target, "://");
    if (!scheme)
        return NULL;
    const char *host = scheme + 3;
    return host + strcspn(host, "/?");
}

unsigned drive_route(struct drive_request *r)
{
    const char *raw = request_path(drive_header(r, DRIVE_TARGET));
    if (!raw)
        return 400;
    unsigned status = decode(r->path, raw, raw + strcspn(raw, "?"));
    if (status)
        return status;
    clean(r->path);
    char *token = r->path + strspn(r->path, "/.");
    size_t len = strlen(token);
    while (len && (token[len - 1] == '.' || token[len - 1] == '/'))
        token[--len] = 0;
    len = strcspn(token, "/");
    if (len != DRIVE_TOKEN_LEN || !crypto_equal(token, r->shares->token, DRIVE_TOKEN_LEN))
        return 403;
    if (!token[len])
        return 400;
    const char *share = token + len + 1;
    size_t share_len = strcspn(share, "/");
    r->relative = share[share_len] ? share + share_len : "/";
    /* The last occurrence wins, as in the reference's argv-to-map assignment. */
    for (int i = r->shares->count; i > 0; i -= 2) {
        const char *name = r->shares->pairs[i - 2];
        if (strlen(name) != share_len || memcmp(name, share, share_len) != 0)
            continue;
        r->share = (unsigned)i / 2;
        r->root = r->shares->pairs[i - 1];
        return disk_path(r->root, r->relative, r->disk) ? 414 : 0;
    }
    return 404;
}

/* The first byte in [p, end) found in stop, or end. */
static const char *find(const char *p, const char *end, const char *stop)
{
    while (p < end && !strchr(stop, *p))
        p++;
    return p;
}

static const char *destination_path(const char *s, const char *end)
{
    const char *first = find(s, end, ":/?#");
    if (first == end || *first != ':')
        return s;
    if (!ascii_is_alpha((unsigned char)*s))
        return NULL;
    for (s++; s < first; s++)
        if (!ascii_is_alnum((unsigned char)*s) && !strchr("+.-", *s))
            return NULL;
    /* An opaque URI has no URL.Path. */
    return end - first > 1 && first[1] == '/' ? first + 1 : end;
}

unsigned drive_resource_path(char out[DRIVE_PATH_MAX + 1], const char *raw, size_t len)
{
    if (len > 3 * (size_t)DRIVE_PATH_MAX)
        return 414;
    const char *end = raw + len;
    const char *path = destination_path(raw, end);
    if (!path)
        return 400;
    int has_host = 0;
    if (end - path >= 2 && path[0] == '/' && path[1] == '/' &&
        (end - path == 2 || path[2] != '/' || path != raw)) {
        path += 2;
        const char *host = find(path, end, "/?#");
        has_host = host != path;
        path = host;
    }
    unsigned status = decode(out, path, find(path, end, "?#"));
    if (status)
        return status;
    return has_host ? 502 : 0;
}

unsigned drive_clean_resource_path(char path[DRIVE_PATH_MAX + 1])
{
    if (path[0] != '/') {
        size_t n = strlen(path);
        if (n == DRIVE_PATH_MAX)
            return 414;
        memmove(path + 1, path, n + 1);
        path[0] = '/';
    }
    clean(path);
    return 0;
}

unsigned drive_destination(struct drive_request *r)
{
    const char *raw = drive_header(r, DRIVE_DESTINATION);
    if (!*raw)
        return 400;
    unsigned status = drive_resource_path(r->destination, raw, strlen(raw));
    if (status)
        return status;
    if (!*r->destination)
        return 502;
    if (!strcmp(r->destination, r->relative))
        return 403;
    status = drive_clean_resource_path(r->destination);
    if (status)
        return status;
    return disk_path(r->root, r->destination, r->dest_disk) ? 414 : 0;
}

const char *drive_proxy_share(const struct drive_request *r)
{
    return r->share && !strcmp(drive_header(r, DRIVE_PROXY), "1")
        ? r->shares->pairs[2 * ((size_t)r->share - 1)]
        : NULL;
}

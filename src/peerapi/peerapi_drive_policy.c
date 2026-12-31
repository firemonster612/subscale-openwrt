/* Apply the reference's Taildrive grants, path cleaning and WebDAV header rewrites.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "peerapi/peerapi_drive_policy.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/path.h"
#include "base/url.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <string.h>
#include <strings.h>

static const char *grant_field(const char *grant, size_t len, const char *name, size_t *size)
{
    size_t cursor = 0, n;
    const char *match = NULL, *value;
    char key[JSON_KEY_MAX];
    while ((value = json_value_next(grant, len, &cursor, key, sizeof key, &n))) {
        if (strcasecmp(key, name) != 0)
            continue;
        match = value;
        *size = n;
    }
    return match;
}

static int read_grant(const char *grant, size_t len, const char *share,
                      enum drive_permission *permission)
{
    if (json_value_is_null(grant, len))
        return 0;
    if (*grant != '{')
        return -1;
    size_t n, cursor = 0, item_len;
    const char *access = grant_field(grant, len, "access", &n);
    enum drive_permission level = DRIVE_PERMISSION_READ;
    if (access && !json_value_is_null(access, n)) {
        if (*access != '"')
            return -1;
        char value[sizeof "rw"];
        if (!json_value_string(access, n, value, sizeof value) && !strcmp(value, "rw"))
            level = DRIVE_PERMISSION_WRITE;
    }
    const char *shares = grant_field(grant, len, "shares", &n);
    if (!shares || json_value_is_null(shares, n))
        return 0;
    if (*shares != '[')
        return -1;
    const char *item;
    while ((item = json_value_item(shares, n, &cursor, &item_len))) {
        if (json_value_is_null(item, item_len))
            continue;
        if (*item != '"')
            return -1;
        /* A grant name longer than the path cannot match it. */
        char name[1024];
        size_t used;
        if (!json_value_string_n(item, item_len, name, sizeof name, &used) &&
            !memchr(name, 0, used) && (!strcmp(name, "*") || !strcmp(name, share)) &&
            level > *permission)
            *permission = level;
    }
    return 0;
}

enum drive_permission peerapi_drive_permission(const char *grants, size_t len, const char *share)
{
    size_t cursor = 0, n;
    const char *grant;
    enum drive_permission permission = DRIVE_PERMISSION_NONE;
    while ((grant = json_value_item(grants, len, &cursor, &n)))
        if (read_grant(grant, n, share, &permission))
            return DRIVE_PERMISSION_INVALID;
    return permission;
}

int peerapi_drive_write_method(const char *method)
{
    static const char *const write[] = {
        "PUT", "POST", "COPY", "LOCK", "UNLOCK", "MKCOL", "MOVE", "PROPPATCH", "DELETE",
    };
    for (size_t i = 0; i < sizeof write / sizeof *write; i++)
        if (!strcmp(method, write[i]))
            return 1;
    return 0;
}

static void clean_components(char *path)
{
    path_clean(path);
    size_t left = strspn(path, "/."), len = strlen(path + left);
    while (len && strchr("/.", path[left + len - 1]))
        len--;
    memmove(path, path + left, len);
    path[len] = 0;
}

int peerapi_drive_clean(char *out, size_t cap, const char *raw)
{
    if (url_unescape(out, cap, raw))
        return -1;
    clean_components(out);
    return 0;
}

int peerapi_drive_path(char *out, size_t cap, const char *raw)
{
    if (url_unescape(out, cap, raw))
        return -1;
    size_t len = strlen(out), prefix = sizeof PEERAPI_DRIVE_PREFIX - 1;
    if (len < prefix || memcmp(out, LIT(PEERAPI_DRIVE_PREFIX)) != 0)
        return 0;
    memmove(out, out + prefix, len - prefix + 1);
    clean_components(out);
    return 1;
}

int peerapi_drive_escape(char *out, size_t cap, const char *path, int path_mode)
{
    size_t used = 0;
    for (; *path; path++) {
        unsigned c = (unsigned char)*path;
        if (used >= cap || cap - used <= 1)
            return -1;
        if (ascii_is_alnum(c) || strchr("/-_.~$&+:=@", (int)c) ||
            (path_mode && strchr(",;", (int)c)))
            out[used++] = (char)c;
        else {
            if (cap - used <= 3)
                return -1;
            out[used++] = '%';
            out[used++] = hex_upper[c >> 4];
            out[used++] = hex_upper[c & 15];
        }
    }
    if (used >= cap)
        return -1;
    out[used] = 0;
    return 0;
}

static const char *destination_path(const char *raw, const char **authority, size_t *len)
{
    const char *first = raw + strcspn(raw, ":/?#");
    if (*first == ':') {
        if (!ascii_is_alpha((unsigned char)*raw))
            return NULL;
        for (const char *p = raw + 1; p < first; p++)
            if (!ascii_is_alnum((unsigned char)*p) && !strchr("+.-", *p))
                return NULL;
        raw = first[1] == '/' ? first + 1 : "";
    }
    if (!strncmp(raw, LIT("//")) && raw[2] != '/') {
        *authority = raw + 2;
        *len = strcspn(*authority, "/?#");
        raw = *authority + *len;
    }
    return raw;
}

unsigned peerapi_drive_destination_path(char *out, size_t cap, const char *raw, const char *host)
{
    const char *authority = "";
    size_t len = 0;
    const char *start = destination_path(raw, &authority, &len);
    char input[1024];
    if (!*raw || !start ||
        fmt(input, sizeof input, "%.*s", (int)strcspn(start, "?#"), start) >= sizeof input ||
        url_unescape(out, cap, input))
        return 400;
    if (host && len) {
        if (*authority == '[' && !memchr(authority, ']', len))
            return 400;
        if (len != strlen(host) || memcmp(authority, host, len) != 0)
            return 502;
    }
    return 0;
}

unsigned peerapi_drive_destination(char *out, size_t cap, const char *raw, const char *child,
                                   unsigned skip)
{
    char path[1024];
    unsigned status = peerapi_drive_destination_path(path, sizeof path, raw, NULL);
    if (status)
        return status;
    clean_components(path);
    const char *name = path;
    for (unsigned i = 0; i < skip; i++) {
        name = strchr(name, '/');
        if (!name)
            return 409;
        name++;
    }
    size_t n = strcspn(name, "/");
    if (n != strlen(child) || memcmp(name, child, n) != 0)
        return 409;
    const char *relative = name[n] ? name + n : "/";
    return peerapi_drive_escape(out, cap, relative, 0) ? 431 : 0;
}

int peerapi_drive_if(char *out, size_t cap, const char *value, const char *relative)
{
    const char *end = *value == '<' ? strchr(value, '>') : NULL;
    if (!end || end == value + 1)
        return fmt_copy(out, cap, value) >= cap ? -1 : 0;
    if (peerapi_drive_escape(out, cap, relative, 0))
        return -1;
    size_t len = strlen(out), tail = strlen(end);
    if (len + tail + 1 >= cap)
        return -1;
    memmove(out + 1, out, len);
    out[0] = '<';
    memcpy(out + len + 1, end, tail + 1);
    return 0;
}

/* Parse a WebDAV If header into its lists and the resource each one names.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/lit.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const char *if_token(const char *s, int *kind, const char **value, size_t *len)
{
    s += strspn(s, " \t");
    *kind = (unsigned char)*s;
    *value = s;
    *len = 0;
    if (!*s || *s == '(' || *s == ')' || *s == '>' || *s == ']')
        return s + !!*s;
    if (*s == '<' || *s == '[') {
        const char *end = strchr(s + 1, *s == '<' ? '>' : ']');
        if (!end) {
            *kind = 0;
            return s;
        }
        *value = s + 1;
        *len = (size_t)(end - *value);
        return end + 1;
    }
    *len = strcspn(s, " \t()<>[]");
    *kind = IS_LIT(s, *len, "Not") ? '!' : 'w';
    return s + *len;
}

/* Read one condition. ETags return an empty token. */
static int condition(const char **at, const char **value, size_t *len)
{
    int kind;
    *at = if_token(*at, &kind, value, len);
    if (kind == ')')
        return 0;
    if (kind == '!')
        *at = if_token(*at, &kind, value, len);
    if (kind == '[')
        *len = 0;
    return kind == '<' || kind == '[' || kind == 'w' ? 1 : -1;
}

static int read_list(struct drive_if *it)
{
    const char *value;
    size_t n;
    it->token_at = it->at;
    if (condition(&it->at, &value, &n) != 1)
        return -1;
    int rc;
    do {
        rc = condition(&it->at, &value, &n);
    } while (rc > 0);
    return rc;
}

void drive_if_start(struct drive_if *it, const char *header, const char *untagged)
{
    it->at = header;
    it->tagged = header[strspn(header, " \t")] == '<';
    it->untagged = it->resource = untagged;
    it->in_share = !it->tagged;
    it->lists = 0;
}

/* Read a tag, which must open a list. A tag outside the share's clean paths is not in_share. */
static int tag(struct drive_if *it, const char *value, size_t n)
{
    it->in_share = !n ||
        (!drive_resource_path(it->path, value, n) &&
         (!*it->path || !drive_clean_resource_path(it->path)));
    it->resource = n ? it->path : it->untagged;
    it->at += strspn(it->at, " \t");
    return *it->at == '(' ? 0 : -1;
}

int drive_if_next(struct drive_if *it)
{
    for (;;) {
        it->at += strspn(it->at, " \t");
        if (!*it->at)
            return it->lists ? 0 : -1;
        const char *value;
        size_t n;
        int kind;
        it->at = if_token(it->at, &kind, &value, &n);
        if (it->tagged && kind == '<') {
            if (tag(it, value, n))
                return -1;
            continue;
        }
        if (kind != '(')
            return -1;
        if (read_list(it))
            return -1;
        it->lists++;
        return 1;
    }
}

int drive_if_next_token(struct drive_if *it, uint64_t *token)
{
    const char *value;
    size_t len;
    /* memLS.lookup in the reference ignores both the Not modifier and ETags. */
    while (it->token_at < it->at && condition(&it->token_at, &value, &len) > 0) {
        if (!len)
            continue;
        *token = drive_lock_token(value, len);
        return 1;
    }
    return 0;
}

int drive_if_refresh_token(struct drive_if *it, const char *header, uint64_t *token)
{
    drive_if_start(it, header, NULL);
    if (drive_if_next(it) != 1)
        return -1;
    const char *at = it->token_at, *value;
    size_t len;
    if (condition(&at, &value, &len) != 1 || !len)
        return -1;
    *token = drive_lock_token(value, len);
    return condition(&at, &value, &len) || drive_if_next(it) != 0 ? -1 : 0;
}

/* Split http URLs, encode URL components and decode bounded path and query values. */
#include "base/url.h"
#include "base/ascii.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/parse.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

int url_http_split(struct url_http *u, const char *url)
{
    *u = (struct url_http){.https = !strncmp(url, LIT("https://"))};
    if (!u->https && strncmp(url, LIT("http://")) != 0)
        return -1;
    const char *s = url + (u->https ? 8 : 7), *end = s + strcspn(s, "/?#"), *port = NULL;
    const char *host = s, *host_end = end;
    if (*s == '[') {
        host = s + 1;
        host_end = memchr(host, ']', (size_t)(end - host));
        if (!host_end || (host_end + 1 < end && host_end[1] != ':'))
            return -1;
        if (host_end + 1 < end)
            port = host_end + 2;
    } else {
        const char *colon = memchr(s, ':', (size_t)(end - s));
        if (colon) {
            host_end = colon;
            port = colon + 1;
        }
    }
    uint64_t number = u->https ? 443 : 80;
    if (host_end == host ||
        (port && (parse_u64(port, (size_t)(end - port), 10, &number) || !number || number > 65535)))
        return -1;
    u->authority = s;
    u->authority_len = (size_t)(end - s);
    u->host = host;
    u->host_len = (size_t)(host_end - host);
    u->rest = end;
    u->port = (uint16_t)number;
    return 0;
}
/* Go 1.27's net/url.resolvePath, with the first slash implicit during the walk.
 * Copyright (c) The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
static void clean_path(char *path, size_t len)
{
    if (!len)
        return;
    char *write = path;
    const char *read = path, *end = path + len;
    int first = 1, dot;
    do {
        const char *slash = memchr(read, '/', (size_t)(end - read));
        size_t n = (size_t)((slash ? slash : end) - read);
        dot = n == 1 && *read == '.';
        if (n == 2 && !memcmp(read, LIT(".."))) {
            while (write > path && write[-1] != '/')
                write--;
            if (write > path)
                write--;
            first = write == path;
            dot = 1;
        } else {
            if (!dot) {
                if (!first)
                    *write++ = '/';
                memmove(write, read, n);
                write += n;
            }
            first = 0;
        }
        if (!slash)
            break;
        read = slash + 1;
    } while (1);
    if (dot)
        *write++ = '/';
    if (write == path || *path != '/') {
        memmove(path + 1, path, (size_t)(write - path));
        *path = '/';
        write++;
    }
    memmove(write, end, strlen(end) + 1);
}
int url_resolve(char *out, size_t cap, const char *base, const char *ref)
{
    int absolute = ref[strcspn(ref, ":/?#")] == ':';
    if (absolute)
        base = ref;
    struct url_http u;
    if (url_http_split(&u, base))
        return -1;
    size_t origin = (size_t)(u.rest - base), left = origin;
    int slash = 0;
    if (absolute)
        left = 0;
    else if (ref[0] == '/' && ref[1] == '/' && !strchr("/?#", ref[2])) {
        left = (size_t)(u.authority - base) - 2;
        origin = left + 2 + strcspn(ref + 2, "/?#");
    } else {
        if (ref[0] == '/' && ref[1] == '/' && strchr("?#", ref[2]))
            ref += 2;
        size_t n = strcspn(u.rest, "?#");
        if (*ref == '?' || !*ref || *ref == '#') {
            const char *query = u.rest + n;
            left += n;
            if (*ref != '?') {
                size_t q = strcspn(query, "#");
                if (q > 1)
                    left += q;
                if (!*ref || !ref[1])
                    ref = query + q;
            }
        } else if (*ref != '/') {
            while (n && u.rest[n - 1] != '/')
                n--;
            left += n;
            slash = !n;
        }
    }
    size_t right = strlen(ref);
    if (left + (size_t)slash + right >= cap)
        return -1;
    memcpy(out, base, left);
    if (slash)
        out[left++] = '/';
    memcpy(out + left, ref, right + 1);
    char *path = out + origin;
    clean_path(path, strcspn(path, "?#"));
    char *hash = strchr(path, '#');
    if (hash && !hash[1])
        *hash = 0;
    return 0;
}
int url_escape(char *out, size_t cap, const char *text)
{
    if (!cap)
        return -1;
    size_t n = 0;
    for (; *text; text++) {
        unsigned c = (unsigned char)*text;
        int plain = ascii_is_alnum(c) || strchr("-_.~", (int)c);
        if (n + (plain ? 1u : 3u) >= cap)
            return -1;
        if (plain)
            out[n++] = (char)c;
        else {
            out[n++] = '%';
            out[n++] = hex_upper[c >> 4];
            out[n++] = hex_upper[c & 15];
        }
    }
    out[n] = 0;
    return 0;
}
static int next_byte(const char **src, const char *end, int form)
{
    unsigned char c = (unsigned char)*(*src)++;
    if (c == '%') {
        if (end - *src < 2)
            return -1;
        int hi = hex_digit((*src)[0]), lo = hex_digit((*src)[1]);
        *src += 2;
        return hi < 0 || lo < 0 ? -1 : hi * 16 + lo;
    }
    return form && c == '+' ? ' ' : c;
}
static int decode(char *out, size_t cap, const char *src, size_t len, int form)
{
    if (!cap)
        return -1;
    const char *end = src + len;
    size_t n = 0;
    while (src < end) {
        int c = next_byte(&src, end, form);
        if (c <= 0 || n + 1 >= cap) {
            out[0] = 0;
            return -1;
        }
        out[n++] = (char)c;
    }
    out[n] = 0;
    return 0;
}
int url_unescape(char *out, size_t cap, const char *path)
{
    return decode(out, cap, path, strlen(path), 0);
}
static int query_key_matches(const char *key, const char *end, const char *name)
{
    while (key < end && *name)
        if (next_byte(&key, end, 1) != (unsigned char)*name++)
            return 0;
    return key == end && !*name;
}
int url_form_type(const char *content_type)
{
    static const char form[] = "application/x-www-form-urlencoded";
    return !strncasecmp(content_type, form, sizeof form - 1) &&
        strchr("; \t", content_type[sizeof form - 1]);
}
int url_form_next(const char *s, size_t len, size_t *at, const char *name, char *out, size_t cap)
{
    if (*at >= len)
        return 0;
    for (const char *q = s + *at, *stop = s + len; q < stop;) {
        const char *end = memchr(q, '&', (size_t)(stop - q));
        end = end ? end : stop;
        const char *eq = memchr(q, '=', (size_t)(end - q));
        const char *value = eq ? eq + 1 : end;
        *at = (size_t)(end - s) + (end < stop);
        if (q < end && query_key_matches(q, eq ? eq : end, name))
            return decode(out, cap, value, (size_t)(end - value), 1) ? -1 : 1;
        q = s + *at;
    }
    return 0;
}
int url_form_value(const char *s, size_t len, const char *name, char *out, size_t cap)
{
    size_t at = 0;
    return url_form_next(s, len, &at, name, out, cap);
}
const char *url_query(const char *query, const char *name, char *out, size_t cap)
{
    return url_form_value(query, strlen(query), name, out, cap) > 0 ? out : NULL;
}

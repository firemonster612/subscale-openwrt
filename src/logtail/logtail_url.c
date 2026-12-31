/* The log target: url.Parse's verdict on it, as Options.init uses it, and the upload URL
 * Logger.url builds from it. After logpolicy/logpolicy.go and Go's net/url,
 * Copyright (c) Tailscale Inc & contributors, Copyright 2009 The Go Authors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "logtail/logtail_internal.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

static int alpha(char c)
{
    return ascii_is_alpha(c);
}
static int digit(char c)
{
    return ascii_is_digit(c);
}
/* getScheme: the length of the scheme before ':', 0 when there is none, -1 when the
 * target starts with ':'. */
static int scheme_len(const char *s)
{
    for (size_t i = 0; s[i]; i++) {
        if (alpha(s[i]) || (i && (digit(s[i]) || strchr("+-.", s[i]))))
            continue;
        if (s[i] != ':')
            return 0;
        return i ? (int)i : -1;
    }
    return 0;
}
/* validOptionalPort: "" or ':' and digits. */
static int valid_port(const char *p, size_t n)
{
    if (!n)
        return 1;
    if (*p != ':')
        return 0;
    for (size_t i = 1; i < n; i++)
        if (!digit(p[i]))
            return 0;
    return 1;
}
/* parseHost's checks: the port's syntax, and the characters url.Parse allows in a host
 * (shouldEscape with encodeHost). Returns NULL or url.Parse's error. */
static const char *host_error(const char *h, size_t n, char *why, size_t cap)
{
    const char *close = n && *h == '[' ? memrchr(h, ']', n) : NULL;
    if (n && *h == '[' && !close)
        return "missing ']' in host";
    const char *port = close ? close + 1 : memrchr(h, ':', n);
    size_t port_len = port ? (size_t)(h + n - port) : 0;
    if (!valid_port(port, port_len)) {
        fmt(why, cap, "invalid port \"%.*s\" after host", (int)port_len, port);
        return why;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)h[i];
        if (c >= 0x80 || alpha((char)c) || digit((char)c) || strchr("-_.~%!$&'()*+,;=:[]<>\"", c))
            continue;
        fmt(why, cap, "invalid character \"%c\" in host name", c);
        return why;
    }
    return NULL;
}
static int fallback(char *why, size_t cap, const char *target, const char *error)
{
    char copy[128];
    fmt_copy(copy, sizeof copy, error); /* error may live in why */
    fmt(why, cap, "parse \"%s\": %s", target, copy);
    return -1;
}

/* url.Parse up to the host: 0 with the scheme, userinfo and host located, or -1 with
 * why set to the reason the reference falls back to the default log host. */
struct parts {
    const char *scheme, *user, *host, *path;
    size_t scheme_len, user_len, host_len;
};
static int split(struct parts *p, const char *target, char *why, size_t cap)
{
    for (const char *c = target; *c; c++)
        if ((unsigned char)*c < 0x20 || *c == 0x7f)
            return fallback(why, cap, target, "net/url: invalid control character in URL");
    int n = scheme_len(target);
    if (n < 0)
        return fallback(why, cap, target, "missing protocol scheme");
    const char *rest = target + (n ? n + 1 : 0);
    size_t rest_len = strcspn(rest, "?#");
    if (!n && *rest != '/' && memchr(rest, ':', strcspn(rest, "/?#")))
        return fallback(why, cap, target, "first path segment in URL cannot contain colon");
    *p = (struct parts){target, NULL, NULL, NULL, (size_t)n, 0, 0};
    if (rest_len < 2 || strncmp(rest, LIT("//")) != 0)
        return 0; /* a path or an opaque URL: no host */
    const char *auth = rest + 2;
    size_t len = strcspn(auth, "/?#");
    const char *at = memrchr(auth, '@', len);
    p->host = at ? at + 1 : auth;
    p->host_len = (size_t)(auth + len - p->host);
    p->path = auth + len;
    if (at) {
        p->user = auth;
        p->user_len = (size_t)(at - auth);
        for (size_t i = 0; i < p->user_len; i++)
            if (!alpha(auth[i]) && !digit(auth[i]) && !strchr("-._:~!$&'()*+,;=%@", auth[i]))
                return fallback(why, cap, target, "net/url: invalid userinfo");
    }
    const char *error = host_error(p->host, p->host_len, why, cap);
    return error ? fallback(why, cap, target, error) : 0;
}

/* What our client cannot send to: NULL, or the reason uploads to this target fail. */
static const char *unusable(const struct parts *p, char *why, size_t cap)
{
    if (!(p->scheme_len == 4 && !strncasecmp(p->scheme, "http", 4)) &&
        !(p->scheme_len == 5 && !strncasecmp(p->scheme, "https", 5))) {
        fmt(why, cap, "unsupported protocol scheme \"%.*s\"", (int)p->scheme_len, p->scheme);
        for (char *c = why; *c; c++)
            if (ascii_is_upper(*c))
                *c = (char)(*c - 'A' + 'a'); /* as url.Parse lowercases it */
        return why;
    }
    if (p->user)
        return "log target user info is not supported";
    if (p->path[strcspn(p->path, "?#")])
        return "log target query or fragment is not supported";
    if (memchr(p->host, '%', p->host_len))
        return "log target host escapes are not supported";
    for (const char *c = p->path; *c; c++)
        if (!alpha(*c) && !digit(*c) && !strchr("-._~!$&'()*+,;=:@/%", *c))
            return "log target path needs escaping";
    return NULL;
}

/* The connection's host, port and Host header; the path Logger.url appends to. */
static const char *locate(struct logtail_url *u, const struct parts *p, const char *private_hex)
{
    size_t n = p->host_len;
    const char *begin = p->host, *colon = memrchr(begin, ':', n);
    if (*begin == '[') {
        const char *close = memrchr(begin, ']', n); /* split checked it is there */
        colon = close + 1 < begin + n ? close + 1 : NULL;
    }
    if (colon && colon == begin + n - 1) {
        n--; /* removeEmptyPort */
        colon = NULL;
    }
    uint64_t port = u->secure ? 443 : 80;
    if (colon &&
        (parse_u64(colon + 1, (size_t)(begin + n - colon - 1), 10, &port) || !port || port > 65535))
        return "log target port is out of range";
    size_t host_len = colon ? (size_t)(colon - begin) : n;
    if (*begin == '[') {
        begin++;
        host_len -= 2;
    }
    if (n >= sizeof u->authority || host_len >= sizeof u->host ||
        fmt(u->path, sizeof u->path, "%s/c/%s/%s", p->path, LOGTAIL_COLLECTION, private_hex) >=
            sizeof u->path)
        return "log target is too long";
    memcpy(u->authority, p->host, n);
    memcpy(u->host, begin, host_len);
    u->port = (uint16_t)port;
    return NULL;
}

int logtail_url_parse(struct logtail_url *u, const char *target, const char *private_hex, char *why,
                      size_t cap)
{
#if defined(__mips__)
    /* GCC 13 LTO can miss the store through split's out parameter. */
    struct parts p = {0};
#else
    struct parts p;
#endif
    memset(u, 0, sizeof *u);
    if (split(&p, target, why, cap))
        return -1;
    if (!p.host_len) {
        fmt(why, cap, "missing host");
        return -1;
    }
    u->secure = p.scheme_len == 5;
    const char *reason = unusable(&p, u->unusable, sizeof u->unusable);
    if (!reason)
        reason = locate(u, &p, private_hex);
    if (reason && reason != u->unusable)
        fmt_copy(u->unusable, sizeof u->unusable, reason);
    return 0;
}

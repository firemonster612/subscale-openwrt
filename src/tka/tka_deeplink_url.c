/* A signing deeplink's URL split as Authority.ValidateDeeplink reads it from url.Parse,
 * URL.EscapedPath and url.Values.Get. The scheme and host are compared first, as written;
 * url.Parse's checks run only on a tailscale://sign-device URL, the one kind that can be
 * accepted. Whether a URL is accepted therefore matches, and so does the error of a URL
 * url.Parse takes, unless its host is an IP literal or escaped.
 * Ported from Go 1.27.4 net/url, Copyright 2009 The Go Authors.
 * SPDX-License-Identifier: BSD-3-Clause; see third_party/go_quote/LICENSE. */
#include "base/ascii.h"
#include "base/hex.h"
#include "base/lit.h"
#include "tka/tka_internal.h"
#include <stddef.h>
#include <string.h>

static int alnum(char c)
{
    return ascii_is_alnum(c);
}

/* Whether s[0..n) is alphanumeric or in set (NUL never is). */
static int allowed(const char *s, size_t n, const char *set)
{
    for (size_t i = 0; i < n; i++)
        if (!alnum(s[i]) && (!s[i] || !strchr(set, s[i])))
            return 0;
    return 1;
}

/* Whether every '%' in s[0..n) starts a %XX escape, as unescape requires. */
static int escapes_ok(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] == '%') {
            if (n - i < 3 || hex_digit(s[i + 1]) < 0 || hex_digit(s[i + 2]) < 0)
                return 0;
            i += 2;
        }
    return 1;
}

/* The byte at s[*i] with its escape decoded (escapes checked); *i moves past it. */
static char decoded(const char *s, size_t *i, int plus)
{
    char c = s[(*i)++];
    if (c == '%') {
        c = (char)(hex_digit(s[*i]) << 4 | hex_digit(s[*i + 1]));
        *i += 2;
    } else if (c == '+' && plus)
        c = ' ';
    return c;
}

/* getScheme: the scheme's length, 0 without one (or for a leading colon, which fails). */
static size_t scheme_len(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!(alnum(c) && (i || c > '9')) && !(i && (c == '+' || c == '-' || c == '.')))
            return c == ':' ? i : 0;
    }
    return 0;
}

/* EscapedPath's components: the raw path when it is validly encoded, else the escape of the
 * unescaped path, whose second component is "v1" exactly when the unescaped one is. */
static int path(const char *p, size_t n, struct tka_link *l)
{
    int raw = allowed(p, n, "-_.~!$&'()*+,;=:@[]%/");
    char v[3]; /* the second component, unescaped, up to one byte past "v1" */
    size_t vn = 0;
    for (size_t i = 0; i < n;) { /* parts counts slashes until the end */
        const char *at = p + i;
        char c = p[i];
        if (raw)
            i++;
        else
            c = decoded(p, &i, 0);
        if (c != '/') {
            if (l->parts == 1 && vn < sizeof v)
                v[vn++] = c;
            continue;
        }
        if (++l->parts == 1)
            l->version = at + 1;
        else if (l->parts == 2)
            l->version_len = (size_t)(at - l->version);
    }
    if (l->parts++ == 1)
        l->version_len = (size_t)(p + n - l->version);
    if (raw)
        return 1;
    l->version = "v1";
    l->version_len = 2;
    return l->parts == 3 && vn == 2 && v[0] == 'v' && v[1] == '1';
}

/* url.Parse's checks of a tailscale://<user>@sign-device URL, whose user information is
 * a[0..at) and path p[0..end): no control bytes before the fragment, validUserinfo, and
 * escapes that unescape; then the path's components. */
static int checked(const char *s, size_t n, const char *at, const char *p, struct tka_link *l)
{
    const char *hash = memchr(s, '#', n);
    const char *fragment = hash ? hash : s + n; /* the '#', or the end when there is none */
    const char *end = l->query ? l->query - 1 : fragment;
    const char *a = s + sizeof "tailscale://" - 1;
    for (const char *c = s; c < fragment; c++)
        if ((unsigned char)*c < ' ' || *c == 0x7f)
            return 0;
    if (at &&
        !(allowed(a, (size_t)(at - a), "-._:~!$&'()*+,;=%@") && escapes_ok(a, (size_t)(at - a))))
        return 0;
    if (hash && !escapes_ok(hash + 1, (size_t)(s + n - hash - 1)))
        return 0;
    return escapes_ok(p, (size_t)(end - p)) && path(p, (size_t)(end - p), l);
}

void tka_link_parse(const char *s, size_t n, struct tka_link *l)
{
    const char *hash = memchr(s, '#', n), *end = hash ? hash : s + n, *at = NULL;
    memset(l, 0, sizeof *l);
    l->scheme = s;
    l->scheme_len = scheme_len(s, (size_t)(end - s));
    if (l->scheme_len != 9)
        return;
    for (size_t i = 0; i < 9; i++) /* url.Parse lower-cases the scheme */
        if ((s[i] | 32) != "tailscale"[i])
            return;
    const char *rest = s + 10, *q = memchr(rest, '?', (size_t)(end - rest));
    l->host = rest;
    if (q) {
        l->query = q + 1;
        l->query_len = (size_t)(end - q - 1);
        end = q;
    }
    if (end - rest >= 2 && !memcmp(rest, LIT("//"))) { /* parseAuthority */
        const char *a = rest + 2, *slash = memchr(a, '/', (size_t)(end - a));
        rest = slash ? slash : end;
        for (const char *p = a; p < rest; p++)
            at = *p == '@' ? p : at;
        l->host = at ? at + 1 : a;
        l->host_len = (size_t)(rest - l->host);
    }
    if (tka_link_signs_device(l))
        l->valid = (unsigned char)checked(s, n, at, rest, l);
}

/* parseQuery then Get: the first pair named key whose name and value unescape, skipping
 * pairs with a semicolon. */
size_t tka_link_query_get(const char *q, size_t n, const char *key, char *out)
{
    size_t want = strlen(key);
    for (const char *p = q, *end = q + n; p < end;) {
        const char *amp = memchr(p, '&', (size_t)(end - p)), *stop = amp ? amp : end;
        const char *eq = memchr(p, '=', (size_t)(stop - p)), *v = eq ? eq + 1 : stop;
        size_t kn = (size_t)((eq ? eq : stop) - p), len = 0;
        if (p != stop && !memchr(p, ';', (size_t)(stop - p)) && escapes_ok(p, kn) &&
            escapes_ok(v, (size_t)(stop - v))) {
            for (size_t i = 0; i < kn && len <= want;)
                out[len++] = decoded(p, &i, 1);
            if (len == want && !memcmp(out, key, want)) {
                len = 0;
                for (size_t i = 0; i < (size_t)(stop - v);)
                    out[len++] = decoded(v, &i, 1);
                return len;
            }
        }
        p = amp ? amp + 1 : end;
    }
    return 0;
}

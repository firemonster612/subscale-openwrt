/* Resolve bounded numeric IGD URLs and relative service paths.
 * Ported from Tailscale net/portmapper.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "portmap/portmap_igd.h"
#include <string.h>

/* An "http://" URL's numeric host and port into url->addr, and its authority into url->host;
 * *rest is set past the authority. */
static int parse_authority(struct portmap_url *url, const char *s, const char **rest)
{
    struct url_http u;
    char host[sizeof url->host];
    if (url_http_split(&u, s) || u.authority_len >= sizeof url->host)
        return -1;
    memcpy(url->host, u.authority, u.authority_len);
    url->host[u.authority_len] = 0;
    memcpy(host, u.host, u.host_len);
    host[u.host_len] = 0;
    if (netaddr_parse(&url->addr, host))
        return -1;
    url->addr.port = u.port;
    *rest = u.rest;
    return 0;
}
/* joined's path with RFC3986 dot segments removed, then its query, into url->path.
 * Percent-encoded delimiters are not decoded. */
static int resolve_path(struct portmap_url *url, const char *joined)
{
    size_t used = 0, pos = 0;
    while (joined[pos] && joined[pos] != '?') {
        if (joined[pos] != '/')
            return -1;
        size_t begin = ++pos;
        while (joined[pos] && joined[pos] != '/' && joined[pos] != '?')
            pos++;
        size_t k = pos - begin;
        if (k == 1 && joined[begin] == '.') {
            if (joined[pos] != '/') {
                if (used + 1 >= sizeof url->path)
                    return -1;
                url->path[used++] = '/';
            }
            continue;
        }
        if (k == 2 && joined[begin] == '.' && joined[begin + 1] == '.') {
            while (used) {
                used--;
                if (url->path[used] == '/')
                    break;
            }
            if (joined[pos] != '/') {
                if (used + 1 >= sizeof url->path)
                    return -1;
                url->path[used++] = '/';
            }
            continue;
        }
        if (used + k + 1 >= sizeof url->path)
            return -1;
        url->path[used++] = '/';
        memcpy(url->path + used, joined + begin, k);
        used += k;
    }
    if (!used)
        url->path[used++] = '/';
    if (used + strlen(joined + pos) >= sizeof url->path)
        return -1;
    memcpy(url->path + used, joined + pos, strlen(joined + pos) + 1);
    return 0;
}
int portmap_url(struct portmap_url *out, const char *s, const struct portmap_url *base)
{
    struct portmap_url url;
    size_t n = strlen(s);
    if (!n || n >= 384)
        return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i];
        if (c <= 32 || c >= 127 || c == '\\' || c == '"' || c == '<' || c == '>')
            return -1;
        if (c == '%' && (i + 2 >= n || hex_digit(s[i + 1]) < 0 || hex_digit(s[i + 2]) < 0))
            return -1;
    }
    const char *path = s;
    if (!strncmp(s, LIT("http://"))) {
        if (parse_authority(&url, s, &path) || *path == '#')
            return -1;
    } else {
        if (!base || strstr(s, "://") || !strncmp(s, LIT("//")))
            return -1;
        url = *base;
    }
    char joined[512];
    size_t len;
    /* goupnp prefixes relative fields with / before resolving the URL. */
    if (base && path == s && *path != '/')
        len = fmt(joined, sizeof joined, "/%s", path);
    else
        len = fmt_copy(joined, sizeof joined, *path ? path : "/");
    if (len >= sizeof joined)
        return -1;
    char *fragment = strchr(joined, '#');
    if (fragment)
        *fragment = 0;
    if (resolve_path(&url, joined))
        return -1;
    *out = url;
    return 0;
}
int portmap_root_url(struct portmap_url *out, const char *location)
{
    if (portmap_url(out, location, NULL))
        return -1;
    const char *colon = strrchr(out->host, ':'), *bracket = strrchr(out->host, ']');
    return colon && (!bracket || colon > bracket) ? 0 : -1;
}

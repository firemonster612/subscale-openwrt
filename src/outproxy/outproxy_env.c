/* Select proxies and exclusions as in golang.org/x/net/http/httpproxy.
 * Copyright (c) The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/ascii.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "outproxy/outproxy.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

enum {
    HOST_CAP = 256,
    USERINFO_CAP = 256,
    PROXY_URL_CAP = 1024,
    NO_PROXY_CAP = 8192,
    AUTH_CAP = (int)sizeof "Basic " + 4 * ((USERINFO_CAP + 2) / 3)
};
struct proxy_env {
    struct outproxy proxy;
    char host[HOST_CAP], auth[AUTH_CAP];
    int self, derp_basic, unsupported;
};
static struct {
    struct proxy_env http, https;
    struct outproxy derp;
    char except[NO_PROXY_CAP];
    int loaded, cgi;
} settings;

static const char *env(const char *lower, const char *upper)
{
    const char *v = getenv(lower);
    return v && *v ? v : getenv(upper);
}

static int userinfo(char out[AUTH_CAP], const char *start, size_t n)
{
    char raw[USERINFO_CAP];
    if (n >= sizeof raw)
        return -1;
    memcpy(raw, start, n);
    raw[n] = 0;
    for (size_t i = 0; i < n; i++)
        if (!(ascii_is_alnum((uint8_t)raw[i]) || strchr("-._~!$&'()*+,;=:%@", raw[i])))
            return -1;
    char *colon = strchr(raw, ':');
    int derp_basic = colon && colon != raw;
    if (!colon) {
        if (n == sizeof raw - 1)
            return -1;
        raw[n++] = ':';
        raw[n] = 0;
        colon = raw + n - 1;
    }
    *colon++ = 0;
    char decoded[USERINFO_CAP + 1];
    if (url_unescape(decoded, sizeof decoded, raw))
        return -1;
    size_t user = strlen(decoded);
    decoded[user++] = ':';
    if (url_unescape(decoded + user, sizeof decoded - user, colon))
        return -1;
    memcpy(out, LIT("Basic "));
    base64_encode(out + sizeof "Basic " - 1, (const uint8_t *)decoded, strlen(decoded));
    return derp_basic;
}

static int valid_host(const char *host)
{
    struct netaddr ip;
    if (!netaddr_parse(&ip, host))
        return 1;
    if (strchr(host, ':'))
        return 0;
    for (; *host; host++)
        if (!(ascii_is_alnum((uint8_t)*host) || strchr("._-", *host)))
            return 0;
    return 1;
}

static void load_proxy(struct proxy_env *e, const char *url)
{
    if (!url || !*url || strnlen(url, PROXY_URL_CAP) == PROXY_URL_CAP)
        return;
    const char *scheme = strstr(url, "://"), *start = scheme ? scheme + 3 : url;
    int https = scheme && scheme - url == 5 && !strncasecmp(url, "https", 5);
    int unsupported = scheme && !https && (scheme - url != 4 || strncasecmp(url, "http", 4) != 0);
    const char *end = start + strcspn(start, "/?#"), *host = start;
    for (const char *p = start; p < end; p++)
        if (*p == '@')
            host = p + 1;
    char authority[HOST_CAP + 16];
    if (fmt(authority, sizeof authority, "%s://%.*s", https ? "https" : "http", (int)(end - host),
            host) >= sizeof authority)
        return;
    struct url_http u;
    if (url_http_split(&u, authority) || u.host_len >= sizeof e->host)
        return;
    memcpy(e->host, u.host, u.host_len);
    e->host[u.host_len] = 0;
    if (!valid_host(e->host))
        return;
    if (host != start) {
        e->derp_basic = userinfo(e->auth, start, (size_t)(host - start - 1));
        if (e->derp_basic < 0)
            return;
    }
    e->unsupported = unsupported;
    e->proxy = (struct outproxy){
        .host = e->host, .auth = e->auth, .port = u.port, .https = (uint8_t)https};
}

static void load(void)
{
    load_proxy(&settings.http, env("http_proxy", "HTTP_PROXY"));
    load_proxy(&settings.https, env("https_proxy", "HTTPS_PROXY"));
    settings.derp = settings.https.proxy;
    if (!settings.https.derp_basic)
        settings.derp.auth = "";
    const char *list = env("no_proxy", "NO_PROXY"), *method = getenv("REQUEST_METHOD");
    if (list && strnlen(list, sizeof settings.except) < sizeof settings.except)
        fmt_copy(settings.except, sizeof settings.except, list);
    settings.cgi = method && *method;
    settings.loaded = 1;
}

static char *split_port(char *rule)
{
    char *colon = strrchr(rule, ':');
    if (*rule == '[') {
        char *bracket = strchr(rule, ']');
        if (bracket && bracket + 1 == colon && colon) {
            *bracket = 0;
            return colon + 1;
        }
    } else if (colon && colon == strchr(rule, ':')) {
        *colon = 0;
        return colon + 1;
    }
    return NULL;
}

static int matches(char *rule, const char *host, const struct netaddr *ip, const char *port)
{
    if (!strcmp(rule, "*"))
        return 1;
    struct netprefix prefix;
    if (!prefix_parse(&prefix, rule)) {
        prefix = prefix_masked(&prefix);
        struct netaddr network = prefix_addr(&prefix), address = *ip;
        netaddr_unmap(&network);
        netaddr_unmap(&address);
        if (network.family != prefix.family) {
            prefix.family = network.family;
            prefix.bits -= 96;
            memcpy(prefix.ip, network.ip, sizeof prefix.ip);
        }
        return prefix_contains(&prefix, &address);
    }
    const char *p = split_port(rule);
    if (p && *p && strcmp(p, port) != 0)
        return 0;
    if (p && *rule == '[')
        rule++;
    struct netaddr literal;
    if (!netaddr_parse(&literal, rule)) {
        struct netaddr unmapped = *ip;
        netaddr_unmap(&unmapped);
        netaddr_unmap(&literal);
        return unmapped.family == literal.family &&
            !memcmp(unmapped.ip, literal.ip, netaddr_ip_len(literal.family));
    }
    if (!*rule || ip->family)
        return 0;
    if (!strncmp(rule, LIT("*.")))
        rule++;
    size_t h = strlen(host), r = strlen(rule);
    if (*rule == '.')
        return h >= r && !strcasecmp(host + h - r, rule);
    return h >= r && !strcasecmp(host + h - r, rule) && (h == r || host[h - r - 1] == '.');
}

static int bypass(const char *host, uint16_t port)
{
    struct netaddr ip = {0}, unmapped;
    const char *zone;
    (void)netaddr_parse_zone(&ip, host, &zone);
    unmapped = ip;
    netaddr_unmap(&unmapped);
    if (!strcmp(host, "localhost") || netaddr_is_loopback(&unmapped))
        return 1;
    char port_text[6];
    fmt(port_text, sizeof port_text, "%u", (unsigned)port);
    for (const char *start = settings.except; *start;) {
        const char *end = start + strcspn(start, ",");
        const char *text = start;
        size_t n = ascii_trim_space(&text, (size_t)(end - text));
        char rule[HOST_CAP + 16];
        if (n && n < sizeof rule) {
            memcpy(rule, text, n);
            rule[n] = 0;
            if (matches(rule, host, &ip, port_text))
                return 1;
        }
        start = *end ? end + 1 : end;
    }
    return 0;
}

static int listener_loopback(const struct netaddr *addr)
{
    return netaddr_is_loopback(addr) &&
        (addr->family == AF_INET6 || (!addr->ip[1] && !addr->ip[2]));
}
static int matches_listener(const char *url, const struct netaddr *addr, const char *literal)
{
    if (!url || !*url)
        return 0;
    if (!strcmp(url, literal))
        return 1;
    if (!listener_loopback(addr))
        return 0;
    char localhost[32];
    fmt(localhost, sizeof localhost, "localhost:%u", (unsigned)addr->port);
    if (!strcmp(url, localhost))
        return 1;
    struct netaddr ip;
    return !netaddr_parse_port(&ip, url) && ip.port == addr->port && listener_loopback(&ip);
}

void outproxy_set_self(const struct netaddr *addr)
{
    if (!settings.loaded)
        load();
    char literal[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(addr, literal, sizeof literal);
    settings.http.self |= matches_listener(env("http_proxy", "HTTP_PROXY"), addr, literal);
    settings.https.self |= matches_listener(env("https_proxy", "HTTPS_PROXY"), addr, literal);
}

const char *outproxy_select(const char *host, uint16_t port, enum outproxy_scheme scheme,
                            const struct outproxy **result)
{
    if (!settings.loaded)
        load();
    *result = NULL;
    const struct proxy_env *e = scheme == OUTPROXY_HTTP ? &settings.http : &settings.https;
    if (!e->proxy.host || e->self)
        return NULL;
    if (scheme == OUTPROXY_HTTP && settings.cgi)
        return "refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy";
    if (bypass(host, port))
        return NULL;
    if (e->unsupported)
        return "unsupported environment proxy scheme";
    *result = scheme == OUTPROXY_DERP ? &settings.derp : &e->proxy;
    return NULL;
}

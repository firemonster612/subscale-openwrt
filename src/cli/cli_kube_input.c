/* Parse a kubeconfig peer argument with Go net/url's authority and error rules.
 * Copyright (c) The Go Authors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_kube.h"
#include <stddef.h>
#include <string.h>
#include <strings.h>

enum url_part {
    URL_PATH,
    URL_HOST,
    URL_USER
};

static const char *input_error(const char *url, const char *end, const char *message)
{
    char quoted[768];
    flag_quote_bytes(quoted, sizeof quoted, url, (size_t)(end - url));
    cli_fail("error parsing inputs: parse %s: %s", quoted, message);
    return NULL;
}

static const char *scheme_end(const char *arg)
{
    if (*arg == ':')
        return arg;
    if (!ascii_is_alpha((unsigned char)*arg))
        return NULL;
    while (ascii_is_alnum((unsigned char)*arg) || (*arg && strchr("+.-", *arg)))
        arg++;
    return *arg == ':' ? arg : NULL;
}

static const char *check_url_part(const char *start, const char *end, enum url_part part,
                                  char message[80])
{
    int zone = 0;
    for (const char *s = start; s < end; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '%') {
            size_t left = (size_t)(end - s);
            if (left >= 3 && hex_digit(s[1]) >= 0 && hex_digit(s[2]) >= 0) {
                if (part == URL_HOST && *start == '[' && !memcmp(s, LIT("%25")))
                    zone = 1;
                if (part != URL_HOST || zone || hex_digit(s[1]) >= 8 || !memcmp(s, LIT("%25"))) {
                    s += 2;
                    continue;
                }
            }
            char quote[16];
            flag_quote_bytes(quote, sizeof quote, s, left < 3 ? left : 3);
            fmt(message, 80, "invalid URL escape %s", quote);
            return message;
        }
        if (c == ']')
            zone = 0;
        if (part == URL_HOST && c < 0x80 && !ascii_is_alnum(c) &&
            !strchr("!$&'()*+,;=:[]<>\"-_.~", c)) {
            char quote[16];
            flag_quote_bytes(quote, sizeof quote, s, 1);
            fmt(message, 80, "invalid character %s in host name", quote);
            return message;
        }
        if (part == URL_USER && !ascii_is_alnum(c) && !strchr("-._~!$&'()*+,;=:@", c))
            return "net/url: invalid userinfo";
    }
    return NULL;
}

static const char *check_url_host(const char *host, const char *end, char message[80])
{
    const char *port;
    if (host < end && *host == '[') {
        const char *bracket = memrchr(host, ']', (size_t)(end - host));
        if (!bracket)
            return "missing ']' in host";
        port = bracket + 1;
    } else {
        port = memrchr(host, ':', (size_t)(end - host));
    }
    if (port && port != end && (*port != ':' || port + 1 + strspn(port + 1, "0123456789") < end)) {
        char quote[48];
        flag_quote_bytes(quote, sizeof quote, port, (size_t)(end - port));
        fmt(message, 80, "invalid port %s after host", quote);
        return message;
    }
    return check_url_part(host, end, URL_HOST, message);
}

const char *cli_kubeconfig_input(const char *arg, char host[KUBE_URL_HOST_CAP], const char **scheme)
{
    const char *raw_end = arg + strcspn(arg, "#"), *colon = scheme_end(arg);
    for (const char *p = arg; p < raw_end; p++)
        if ((unsigned char)*p < ' ' || *p == 0x7f)
            return input_error(arg, raw_end, "net/url: invalid control character in URL");
    if (colon == arg)
        return input_error(arg, raw_end, "missing protocol scheme");

    const char *path = colon ? colon + 1 : arg;
    const char *end = path + strcspn(path, "?#");
    int explicit_http = colon && colon - arg == sizeof "http" - 1 && !strncasecmp(arg, LIT("http"));
    int explicit_https =
        colon && colon - arg == sizeof "https" - 1 && !strncasecmp(arg, LIT("https"));
    host[0] = 0;

    char message[80];
    const char *error = NULL;
    if (end - path >= 2 && !memcmp(path, LIT("//")) &&
        (colon || end - path == 2 || path[2] != '/')) {
        const char *auth = path + 2, *at = auth + strcspn(auth, "/?#");
        const char *user_end = memrchr(auth, '@', (size_t)(at - auth));
        const char *start = user_end ? user_end + 1 : auth;
        error = check_url_host(start, at, message);
        if (!error && user_end)
            error = check_url_part(auth, user_end, URL_USER, message);
        if (!error && (explicit_http || explicit_https)) {
            size_t n = (size_t)(at - start);
            if (n >= KUBE_URL_HOST_CAP)
                error = "host name too long";
            else {
                memcpy(host, start, n);
                host[n] = 0;
                if (url_unescape(host, KUBE_URL_HOST_CAP, host))
                    error = "invalid host name";
            }
        }
        path = at;
    } else if (!colon && memchr(path, ':', strcspn(path, "/?#")))
        error = "first path segment in URL cannot contain colon";
    if (!error && (!colon || *path == '/'))
        error = check_url_part(path, end, URL_PATH, message);
    if (error)
        return input_error(arg, raw_end, error);
    if (*raw_end) {
        const char *fragment_end = raw_end + strlen(raw_end);
        error = check_url_part(raw_end + 1, fragment_end, URL_PATH, message);
        if (error)
            return input_error(arg, fragment_end, error);
    }
    if (!explicit_http && !explicit_https)
        return arg;
    *scheme = explicit_http ? "http://" : "https://";
    return host;
}

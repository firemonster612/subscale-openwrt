/* Normalize serve targets and validate mount paths as the pinned CLI does.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_netip.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_status.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

const char *cli_serve_type_name(enum cli_serve_type type)
{
    static const char *const names[] = {
        [CLI_SERVE_HTTPS] = "https",
        [CLI_SERVE_HTTP] = "http",
        [CLI_SERVE_TCP] = "tcp",
        [CLI_SERVE_TLS] = "tls-terminated-tcp",
        [CLI_SERVE_TUN] = "unknownServeType",
    };
    return names[type];
}
void cli_serve_service_host(char out[SERVE_KEY_MAX], const char *service, const char *suffix)
{
    fmt(out, SERVE_KEY_MAX, "%s.%s", cli_service_label(service), suffix);
}
void cli_serve_host(char out[SERVE_KEY_MAX], const struct cli_status *st, const char *service)
{
    if (*service) {
        cli_serve_service_host(out, service, st->magic_dns_suffix);
        return;
    }
    fmt_copy(out, SERVE_KEY_MAX, st->self.dns_name);
    size_t n = strlen(out);
    if (n && out[n - 1] == '.')
        out[n - 1] = 0;
}
/* cli_fail with text quoted as Go's %q does, for f's one %s. */
static int fail_quoted(const char *f, const char *text)
{
    char quoted[4 * SERVE_STRING_MAX + 3];
    flag_quote(quoted, sizeof quoted, text);
    return cli_fail(f, quoted);
}
int cli_serve_mount(char out[SERVE_KEY_MAX], const char *path)
{
    if (fmt(out, SERVE_KEY_MAX, "%s%s", *path == '/' ? "" : "/", path) >= SERVE_KEY_MAX)
        return fail_quoted("invalid mount point %s", path);
    for (const char *at = out + 1; *at;) {
        size_t n = strcspn(at, "/");
        if (!n || (n == 1 && *at == '.') || IS_LIT(at, n, ".."))
            return fail_quoted("invalid mount point %s", out);
        at += n;
        if (*at)
            at++;
    }
    return 0;
}
struct serve_url {
    char url[SERVE_STRING_MAX + 1]; /* the target as url.ParseRequestURI parses it */
    size_t scheme_n;                /* the scheme's length at the start of url */
    char authority[SERVE_STRING_MAX + 1], host[SERVE_STRING_MAX + 1];
    char user[3 * SERVE_STRING_MAX + 2]; /* userinfo and '@' as url.URL writes it back, or "" */
    const char *host_port;               /* the authority after its userinfo */
    const char *suffix;
    const char *port;
};
/* Whether u's scheme is name, which is lower-case: url.Parse lowercases the scheme. */
static int scheme_is(const struct serve_url *u, const char *name)
{
    return strlen(name) == u->scheme_n && !strncasecmp(u->url, name, u->scheme_n);
}
/* Fails with the url.Error url.ParseRequestURI returns for url: before, then detail quoted
 * as Go's %q unless it is NULL, then after. */
static int parse_fail(const char *url, const char *before, const char *detail, const char *after)
{
    char quoted_url[4 * SERVE_STRING_MAX + 3], quoted[4 * SERVE_STRING_MAX + 3] = "";
    flag_quote(quoted_url, sizeof quoted_url, url);
    if (detail)
        flag_quote(quoted, sizeof quoted, detail);
    return cli_fail("invalid URL parse %s: %s%s%s", quoted_url, before, quoted, after);
}
/* url's EscapeError for the escape at s, of which left bytes remain: at most three of them. */
static int escape_fail(const char *url, const char *s, size_t left)
{
    char piece[4];
    size_t n = left < 3 ? left : 3;
    memcpy(piece, s, n);
    piece[n] = 0;
    return parse_fail(url, "invalid URL escape ", piece, "");
}
/* Writes c as %XX, the upper-case escape url.URL writes; returns the end. */
static char *put_escaped(char *out, unsigned char c)
{
    *out++ = '%';
    *out++ = hex_upper[c >> 4];
    *out++ = hex_upper[c & 15];
    return out;
}
/* One part of a userinfo, unescaped as url.unescape does and escaped again for
 * encodeUserPassword. Returns the end of out, or NULL after a malformed escape. */
static char *user_part(char *out, const char *part, size_t len, const char *url)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)part[i];
        if (c == '%') {
            if (i + 2 >= len || hex_digit(part[i + 1]) < 0 || hex_digit(part[i + 2]) < 0) {
                escape_fail(url, part + i, len - i);
                return NULL;
            }
            c = (unsigned char)(hex_digit(part[i + 1]) << 4 | hex_digit(part[i + 2]));
            i += 2;
        }
        if (ascii_is_alnum((char)c) || (c && strchr("-_.~$&+,;=", c)))
            *out++ = (char)c;
        else
            out = put_escaped(out, c);
    }
    return out;
}
/* The userinfo of len bytes before the authority's last '@', checked as
 * url.parseAuthority does: the username, then after the first ':' the password. Each byte
 * takes at most three in u->user. */
static int split_user(struct serve_url *u, size_t len)
{
    const char *info = u->authority;
    for (size_t i = 0; i < len; i++)
        if (!ascii_is_alnum(info[i]) && !strchr("-._:~!$&'()*+,;=%@", info[i]))
            return parse_fail(u->url, "net/url: invalid userinfo", NULL, "");
    const char *colon = memchr(info, ':', len);
    size_t name = colon ? (size_t)(colon - info) : len;
    char *out = user_part(u->user, info, name, u->url);
    if (out && colon) {
        *out++ = ':';
        out = user_part(out, colon + 1, len - name - 1, u->url);
    }
    if (!out)
        return 1;
    *out++ = '@';
    *out = 0;
    return 0;
}
/* A byte url.parseHost keeps in a host as it is: shouldEscape(c, encodeHost) is false. */
static int host_plain(char c)
{
    return c && (ascii_is_alnum(c) || strchr("!\"$&'()*+,-.:;<=>[]_~", c));
}
/* url.unescape's rule for an escape in a host: only of a non-ASCII byte or '%'. */
static int host_escape_ok(const char *escape)
{
    return hex_digit(escape[1]) >= 8 || !strncmp(escape, LIT("%25"));
}
/* url.unescape's rule for an escape in an IPv6 zone: of '%', a space, or a byte a host may
 * hold as it is. */
static int zone_escape_ok(const char *escape)
{
    char c = (char)(hex_digit(escape[1]) << 4 | hex_digit(escape[2]));
    return !strncmp(escape, LIT("%25")) || c == ' ' || host_plain(c);
}
/* url.unescape's checks of the host bytes from p to stop: only host bytes as they are, and
 * well-formed escapes that escape_ok allows. */
static int check_host_bytes(const char *url, const char *p, const char *stop,
                            int (*escape_ok)(const char *escape))
{
    for (; p < stop; p++) {
        if (*p == '%') {
            size_t left = (size_t)(stop - p);
            if (left < 3 || hex_digit(p[1]) < 0 || hex_digit(p[2]) < 0)
                return escape_fail(url, p, left);
            if (!escape_ok(p))
                return escape_fail(url, p, 3);
            p += 2;
        } else if ((unsigned char)*p < 0x80 && !host_plain(*p)) {
            const char piece[2] = {*p, 0};
            return parse_fail(url, "invalid character ", piece, " in host name");
        }
    }
    return 0;
}
/* url.parseHost's checks of an authority's host and port after its brackets, as of Go 1.27:
 * digits only after the port's colon, then the host's bytes. Inside brackets the zone, from
 * the first "%25" on, takes the zone's escape rule. */
static int check_host(const struct serve_url *u, const char *host, const char *colon)
{
    if (colon && *colon && (*colon != ':' || colon[1 + strspn(colon + 1, "0123456789")]))
        return parse_fail(u->url, "invalid port ", colon, " after host");
    if (*host != '[')
        return check_host_bytes(u->url, host, host + strlen(host), host_escape_ok);
    /* Only the port's digits follow the ']' before colon, so no "%25" lies past it. */
    const char *bracket = colon - 1, *zone = strstr(host, "%25");
    if (!zone)
        return check_host_bytes(u->url, host + 1, bracket, host_escape_ok);
    return check_host_bytes(u->url, host + 1, zone, host_escape_ok) ||
        check_host_bytes(u->url, zone, bracket, zone_escape_ok);
}
/* url.parseHost's last check of a bracketed host whose escapes check_host passed: decoded,
 * it must be an IPv6 address, which becomes u->host. */
static int check_ip_literal(struct serve_url *u)
{
    char decoded[SERVE_STRING_MAX + 1], why[CLI_NETIP_ERROR_MAX];
    if (url_unescape(decoded, sizeof decoded, u->host))
        return parse_fail(u->url, "invalid host", NULL, "");
    int family = cli_netip_parse_addr(decoded, why);
    if (!family)
        return parse_fail(u->url, "invalid host: ", NULL, why);
    if (family == 4)
        return parse_fail(u->url, "invalid IP-literal", NULL, "");
    fmt_copy(u->host, sizeof u->host, decoded);
    return 0;
}
/* Splits target, with scheme:// in front when it names none as both Go callers add it. */
static int split_target(struct serve_url *u, const char *target, const char *scheme)
{
    int typed = strstr(target, "://") != NULL;
    if (fmt(u->url, sizeof u->url, "%s%s%s", typed ? "" : scheme, typed ? "" : "://", target) >=
        sizeof u->url)
        return cli_fail("target too long");
    const char *sep = strstr(u->url, "://"), *auth = sep + 3;
    u->scheme_n = (size_t)(sep - u->url);
    size_t n = strcspn(auth, "/?#");
    memcpy(u->authority, auth, n);
    u->authority[n] = 0;
    u->suffix = auth + n;
    char *at = strrchr(u->authority, '@'), *host = at ? at + 1 : u->authority;
    u->host_port = host;
    if (*host && strchr(host + 1, '['))
        return parse_fail(u->url, "invalid IP-literal", NULL, "");
    char *colon;
    u->port = "";
    if (*host == '[') {
        char *end = strrchr(host, ']');
        if (!end)
            return parse_fail(u->url, "missing ']' in host", NULL, "");
        colon = end + 1;
        if (*colon == ':')
            u->port = colon + 1;
        fmt(u->host, sizeof u->host, "%.*s", (int)(end - host - 1), host + 1);
    } else {
        /* A port follows the first colon in http and https URLs, else the last. */
        colon =
            scheme_is(u, "http") || scheme_is(u, "https") ? strchr(host, ':') : strrchr(host, ':');
        if (colon)
            u->port = colon + 1;
        fmt(u->host, sizeof u->host, "%.*s", (int)(colon ? colon - host : (long)strlen(host)),
            host);
    }
    if (check_host(u, host, colon) || (*host == '[' && check_ip_literal(u)))
        return 1;
    u->user[0] = 0;
    return at ? split_user(u, (size_t)(at - u->authority)) : 0;
}
/* ExpandProxyTargetValue's host check: an IP address or a valid DNS hostname. */
static int valid_host(const char *host)
{
    struct netaddr addr;
    if (!netaddr_parse(&addr, host))
        return 1;
    if (!cli_dns_hostname_valid(host))
        return 1;
    cli_clear_error();
    return 0;
}
/* A path byte url.URL writes as it is: shouldEscape(c, encodePath) is false. */
static int path_plain(char c)
{
    return c && (ascii_is_alnum(c) || strchr("-._~$&+,/:;=@", c));
}
/* The path and query after a target's authority, as url.URL's String writes them back: the
 * path as typed when every byte may stand in an escaped path (url.validEncoded), else
 * decoded and escaped again; the query as typed. Fails as url.ParseRequestURI does on a
 * malformed escape in the path. */
static int escape_rest(char out[SERVE_STRING_MAX + 1], const char *rest, const char *url)
{
    size_t path = strcspn(rest, "?"), n = 0;
    int typed = 1;
    for (size_t i = 0; i < path; i++) {
        if (rest[i] == '%' &&
            (i + 2 >= path || hex_digit(rest[i + 1]) < 0 || hex_digit(rest[i + 2]) < 0))
            return escape_fail(url, rest + i, path - i);
        typed = typed && (rest[i] == '%' || path_plain(rest[i]) || strchr("!'()*[]", rest[i]));
    }
    for (size_t i = 0; i < path; i++) {
        if (n + 3 > SERVE_STRING_MAX)
            return cli_fail("target too long");
        unsigned char c = (unsigned char)rest[i];
        if (!typed && c == '%') {
            c = (unsigned char)(hex_digit(rest[i + 1]) << 4 | hex_digit(rest[i + 2]));
            i += 2;
        }
        if (typed || path_plain((char)c)) {
            out[n++] = (char)c;
            continue;
        }
        n = (size_t)(put_escaped(out + n, c) - out);
    }
    return fmt_copy(out + n, SERVE_STRING_MAX + 1 - n, rest + path) > SERVE_STRING_MAX - n
        ? cli_fail("target too long")
        : 0;
}
static int is_localhost(const char *host)
{
    return !strcmp(host, "localhost") || !strcmp(host, "127.0.0.1") || !strcmp(host, "::1");
}
int cli_serve_target(char out[SERVE_STRING_MAX + 1], const char *target, enum cli_serve_type type)
{
    int tcp = type == CLI_SERVE_TCP || type == CLI_SERVE_TLS;
    const char *scheme = tcp ? "tcp" : "http";
    uint64_t port;
    if (!*target)
        return cli_fail("empty target");
    if (!parse_u64(target, strlen(target), 10, &port) && port <= 65535) {
        fmt(out, SERVE_STRING_MAX + 1, "%s://127.0.0.1:%u", scheme, (unsigned)port);
        return 0;
    }
    if (!strncmp(target, LIT("unix:"))) {
        if (!target[5])
            return cli_fail("unix socket path cannot be empty");
        return fmt_copy(out, SERVE_STRING_MAX + 1, target) > SERVE_STRING_MAX
            ? cli_fail("target too long")
            : 0;
    }
    struct serve_url u;
    if (split_target(&u, target, scheme))
        return 1;
    char rest[SERVE_STRING_MAX + 1];
    if (escape_rest(rest, u.suffix, u.url))
        return 1;
    if (!scheme_is(&u, scheme) &&
        (tcp || (!scheme_is(&u, "https") && !scheme_is(&u, "https+insecure"))))
        return cli_fail("must be a URL starting with one of the supported schemes: %s",
                        tcp ? "[tcp unix]" : "[http https https+insecure unix]");
    int local = is_localhost(u.host);
    if (local && !*u.port)
        return fail_quoted("port required for localhost target %s", u.url);
    if (!local && !valid_host(u.host))
        return fail_quoted("invalid hostname or IP address %s", u.host);
    if (!local && !strstr(target, "://"))
        return fail_quoted("non-localhost target %s must include a scheme", u.url);
    if (*u.port && (parse_u64(u.port, strlen(u.port), 10, &port) || !port || port > 65535))
        return fail_quoted("invalid port %s", u.port);
    size_t n;
    if (*u.port)
        n = fmt(out, SERVE_STRING_MAX + 1, "%.*s://%s%s%s%s:%u%s", (int)u.scheme_n, u.url, u.user,
                strchr(u.host, ':') ? "[" : "", u.host, strchr(u.host, ':') ? "]" : "",
                (unsigned)port, rest);
    else
        n = fmt(out, SERVE_STRING_MAX + 1, "%.*s://%s%s%s", (int)u.scheme_n, u.url, u.user,
                u.host_port, rest);
    for (size_t i = 0; i < u.scheme_n; i++)
        out[i] = ascii_to_lower(out[i]);
    return n > SERVE_STRING_MAX ? cli_fail("target too long") : 0;
}

int cli_serve_remote(const char *target)
{
    uint64_t port;
    if (!*target || *target == '/' || !strncmp(target, LIT("text:")) ||
        !strncmp(target, LIT("unix:")) ||
        (!parse_u64(target, strlen(target), 10, &port) && port <= 65535))
        return 0;
    struct serve_url u;
    if (split_target(&u, target, "tmp") || !valid_host(u.host)) {
        cli_clear_error();
        return 0;
    }
    if (is_localhost(u.host))
        return 0;
    struct lc_response r;
    if (lc_get("/localapi/v0/check-so-mark-in-use", &r)) {
        cli_log_time();
        fd_printf(2, "error checking SO mark in use: %s\n", cli_error_text());
        cli_clear_error();
        return 0;
    }
    struct cli_json_view mark = cli_json_get(lc_json(&r), "UseSOMark");
    return mark.json && IS_LIT(mark.json, mark.len, "true")
        ? 0
        : cli_fail("Warning: the Linux tailscaled without SO_MARK doesn't support connecting to "
                   "remote destinations from non-default route, see "
                   "tailscale.com/kb/1552/tailscale-services for detail.");
}

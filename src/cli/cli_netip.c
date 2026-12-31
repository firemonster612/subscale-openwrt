/* netip.ParseAddr, net.SplitHostPort and port parsing with Go's error wording for CLI options.
 * Copyright 2020 The Go Authors. SPDX-License-Identifier: BSD-3-Clause.
 * Ported from Go 1.27.4 net/netip/netip.go; see third_party/go_quote/LICENSE. */
#include "cli/cli_netip.h"
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include <stdint.h>
#include <string.h>

/* Why ParseAddr gave up, and the unparsed rest it names, or NULL. */
struct netip_error {
    const char *reason, *at;
};
static int refuse(struct netip_error *e, const char *reason, const char *at)
{
    e->reason = reason;
    e->at = at;
    return 0;
}
/* parseIPv4Fields: four dotted decimal octets up to the end of s. */
static int ipv4_fields(const char *s, struct netip_error *e)
{
    unsigned value = 0, digits = 0, dots = 0;
    for (const char *p = s; *p; p++) {
        if (ascii_is_digit((unsigned char)*p)) {
            if (digits == 1 && !value)
                return refuse(e, "IPv4 field has octet with leading zero", NULL);
            value = value * 10 + (unsigned)(*p - '0');
            digits++;
            if (value > 255)
                return refuse(e, "IPv4 field has value >255", NULL);
        } else if (*p != '.')
            return refuse(e, "unexpected character", p);
        else if (p == s || !p[1] || p[-1] == '.')
            return refuse(e, "IPv4 field must have at least one digit", p);
        else if (dots++ == 3)
            return refuse(e, "IPv4 address too long", NULL);
        else
            value = digits = 0;
    }
    return dots < 3 ? refuse(e, "IPv4 address too short", NULL) : 4;
}
/* parseIPv6 on an address whose zone is cut off: 16 bytes of colon-separated hex groups, at
 * most one "::", and dotted IPv4 in place of the last two groups. */
static int ipv6(const char *s, struct netip_error *e)
{
    int filled = 0, ellipsis = 0;
    if (s[0] == ':' && s[1] == ':') {
        ellipsis = 1;
        s += 2;
        if (!*s)
            return 6;
    }
    while (filled < 16) {
        const char *p = s;
        unsigned group = 0;
        for (; hex_digit(*p) >= 0; p++) {
            group = group << 4 | (unsigned)hex_digit(*p);
            if (p - s > 3)
                return refuse(e, "each group must have 4 or less digits", s);
            if (group > 0xffff)
                return refuse(e, "IPv6 field has value >=2^16", s);
        }
        if (p == s)
            return refuse(e, "each colon-separated field must have at least one digit", s);
        if (*p == '.') {
            if (!ellipsis && filled != 12)
                return refuse(
                    e, "embedded IPv4 address must replace the final 2 fields of the address", s);
            if (filled + 4 > 16)
                return refuse(
                    e, "too many hex fields to fit an embedded IPv4 at the end of the address", s);
            if (!ipv4_fields(s, e))
                return 0;
            filled += 4;
            s += strlen(s);
            break;
        }
        filled += 2;
        s = p;
        if (!*s)
            break;
        if (*s != ':')
            return refuse(e, "unexpected character, want colon", s);
        if (!s[1])
            return refuse(e, "colon must be followed by more characters", s);
        s++;
        if (*s == ':') {
            if (ellipsis)
                return refuse(e, "multiple :: in address", s);
            ellipsis = 1;
            s++;
            if (!*s)
                break;
        }
    }
    if (*s)
        return refuse(e, "trailing garbage after address", s);
    if (filled < 16 && !ellipsis)
        return refuse(e, "address string too short", NULL);
    if (filled == 16 && ellipsis)
        return refuse(e, "the :: must expand to at least one field of zeros", NULL);
    return 6;
}
/* ParseAddr: the first '.', ':' or '%' picks the parse. text loses its zone. */
static int parse_addr(char *text, struct netip_error *e)
{
    char kind = text[strcspn(text, ".:%")], *zone = strchr(text, '%');
    if (kind == '.')
        return ipv4_fields(text, e);
    if (kind == '%')
        return refuse(e, "missing IPv6 address", NULL);
    if (!kind)
        return refuse(e, "unable to parse IP", NULL);
    if (zone && !zone[1])
        return refuse(e, "zone must be a non-empty string", NULL);
    if (zone)
        *zone = 0;
    return ipv6(text, e);
}
int cli_netip_parse_addr(const char *host, char why[CLI_NETIP_ERROR_MAX])
{
    char text[CLI_NETIP_HOST_MAX + 1];
    fmt_copy(text, sizeof text, host);
    struct netip_error e;
    int family = parse_addr(text, &e);
    if (family)
        return family;
    size_t n = fmt(why, CLI_NETIP_ERROR_MAX, "ParseAddr(");
    n += flag_quote(why + n, CLI_NETIP_ERROR_MAX - n, host);
    n += fmt(why + n, CLI_NETIP_ERROR_MAX - n, "): %s", e.reason);
    if (e.at) {
        n += fmt(why + n, CLI_NETIP_ERROR_MAX - n, " (at ");
        n += flag_quote(why + n, CLI_NETIP_ERROR_MAX - n, e.at);
        fmt(why + n, CLI_NETIP_ERROR_MAX - n, ")");
    }
    return 0;
}

const char *cli_netip_split_host_port(char *text, char **host, char **port)
{
    char *colon = strrchr(text, ':');
    if (!colon)
        return "missing port in address";
    char *close = text;
    *host = text;
    if (*text == '[') {
        close = strchr(text, ']');
        if (!close)
            return "missing ']' in address";
        if (close + 1 != colon)
            return close[1] == ':' ? "too many colons in address" : "missing port in address";
        (*host)++;
        close++;
    } else if (strchr(text, ':') != colon)
        return "too many colons in address";
    if (strchr(*host, '['))
        return "unexpected '[' in address";
    if (strchr(close, ']'))
        return "unexpected ']' in address";
    *port = colon + 1;
    *(*text == '[' ? close - 1 : colon) = 0;
    return NULL;
}

const char *cli_netip_parse_port(const char *text, unsigned *port)
{
    *port = 0;
    if (!*text)
        return "invalid syntax";
    for (; *text; text++) {
        if (*text < '0' || *text > '9')
            return "invalid syntax";
        *port = *port * 10 + (unsigned)(*text - '0');
        if (*port > UINT16_MAX)
            return "value out of range";
    }
    return NULL;
}

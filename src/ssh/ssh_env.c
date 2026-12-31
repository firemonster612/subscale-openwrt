/* Apply SSH AcceptEnv wildcards, key syntax restrictions and the unconditional denylist.
 * Ported from Tailscale v1.104.7 ssh/tailssh, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/lit.h"
#include "netmap/netmap_ssh.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/ssh_wire.h"
#include "ssh/ssh_policy.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int dangerous(const char *name, size_t n)
{
    char upper[257];
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!(c == '_' || c == '-' || ascii_is_alnum(c)))
            return 1;
        upper[i] = (char)(ascii_is_lower(c) ? c - ('a' - 'A') : c);
    }
    upper[n] = 0;
    static const char *const denied[] = {"GOTRACEBACK", "GCONV_PATH",  "LOCPATH",       "NLSPATH",
                                         "HOSTALIASES", "RES_OPTIONS", "GLIBC_TUNABLES"};
    if (!strncmp(upper, LIT("LD_")) || !strncmp(upper, LIT("DYLD_")))
        return 1;
    for (size_t i = 0; i < sizeof denied / sizeof denied[0]; i++)
        if (!strcmp(upper, denied[i]))
            return 1;
    return !n;
}
static int pattern_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    if (t != JSON_STR || truncated || n >= 2049 || memchr(s, 0, n))
        return 1;
    ((char *)ctx)[n] = 0;
    return 0;
}
static int decode_pattern(const char *s, size_t n, char out[2049])
{
    struct json_parser parser;
    json_init(&parser, out, 2049, pattern_token, out);
    return json_feed(&parser, (const uint8_t *)s, n) >= 0 &&
        json_feed(&parser, NULL, 0) == JSON_DONE;
}
static int matches(const char *p, const char *target, size_t n)
{
    const char *star = NULL;
    size_t t = 0, star_t = 0;
    while (t < n) {
        if (*p == '*') {
            star = ++p;
            star_t = t;
        } else if (*p && (*p == '?' || *p == target[t])) {
            p++;
            t++;
        } else if (star) {
            p = star;
            t = ++star_t;
        } else
            return 0;
    }
    while (*p == '*')
        p++;
    return !*p;
}
static int contains_pattern(struct ssh_slice patterns, const char *old)
{
    size_t cursor = 0, n, length = strlen(old);
    int wildcard = strpbrk(old, "*?") != NULL;
    const char *item;
    while ((item = json_value_item((const char *)patterns.p, patterns.n, &cursor, &n))) {
        char fresh[2049];
        if (decode_pattern(item, n, fresh) &&
            (!strcmp(old, fresh) || (!wildcard && matches(fresh, old, length))))
            return 1;
    }
    return 0;
}
int ssh_env_narrowed(struct ssh_slice old, struct ssh_slice fresh)
{
    size_t cursor = 0, n;
    const char *item;
    while ((item = json_value_item((const char *)old.p, old.n, &cursor, &n))) {
        char pattern[2049];
        if (!decode_pattern(item, n, pattern) || !contains_pattern(fresh, pattern))
            return 1;
    }
    return 0;
}
int ssh_env_accept(const char *patterns, size_t n, const char *pair, size_t len)
{
    if (!n || !patterns || *patterns != '[')
        return 0;
    size_t cursor = 0, pn;
    const char *pattern = json_value_item(patterns, n, &cursor, &pn);
    if (!pattern)
        return 0;
    const char *eq = memchr(pair, '=', len);
    if (!eq)
        return -1;
    size_t name_len = (size_t)(eq - pair);
    if (name_len > 256 || memchr(pair, 0, len) || dangerous(pair, name_len))
        return 0;
    unsigned count = 0;
    int accepted = 0;
    do {
        char text[2049];
        if (++count > SSH_POLICY_ENV)
            return 0;
        if (decode_pattern(pattern, pn, text) && matches(text, pair, name_len))
            accepted = 1;
    } while ((pattern = json_value_item(patterns, n, &cursor, &pn)));
    return accepted;
}
int ssh_env_default(const char *pair, size_t len)
{
    static const char patterns[] = "[\"TERM\",\"LANG\",\"LC_*\"]";
    if (ssh_env_accept(patterns, sizeof patterns - 1, pair, len) != 1)
        return 0;
    const char *value = memchr(pair, '=', len);
    size_t n = len - (size_t)(++value - pair);
    return !memchr(value, '/', n) && (!strncmp(pair, LIT("TERM=")) || !n || *value != '-');
}

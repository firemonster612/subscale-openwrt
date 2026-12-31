/* Apply the command-specific flag setters used by ffcomplete. */
/* After cmd/tailscale/cli/{file,serve_v2}.go. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/utf8.h"
#include "cli/cli_completion.h"
#include "cli/cli_dns_name.h"
#include "cli_completion_runes.inc"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t range_value(const uint8_t **next)
{
    uint32_t value = 0;
    unsigned shift = 0, byte;
    do {
        byte = *(*next)++;
        value |= (byte & 127) << shift;
        shift += 7;
    } while (byte & 128);
    return value;
}

static bool letter_or_number(uint32_t rune)
{
    if (rune < 128)
        return ascii_is_alnum(rune);
    const uint8_t *p = cli_app_cap_runes;
    uint32_t start = 128;
    while (p < cli_app_cap_runes + sizeof cli_app_cap_runes) {
        start += range_value(&p);
        uint32_t end = start + range_value(&p);
        if (rune < start)
            return false;
        if (rune <= end)
            return true;
        start = end + 1;
    }
    return false;
}

static size_t trim_space(const char **text, size_t len)
{
    const uint8_t *s = (const uint8_t *)*text;
    size_t first = len, last = len;
    for (size_t i = 0; i < len;) {
        uint32_t rune;
        unsigned n = utf8_decode(s + i, len - i, &rune);
        if (!n) {
            rune = 0xfffd;
            n = 1;
        }
        if (!utf8_is_space(rune)) {
            if (first == len)
                first = i;
            last = i + n;
        }
        i += n;
    }
    *text += first;
    return last - first;
}

/* At least two nonempty domain labels and a nonempty capability name. */
static bool valid_app_cap(const char *text, size_t len)
{
    const uint8_t *s = (const uint8_t *)text;
    bool content = false, dotted = false, name = false;
    for (size_t i = 0; i < len;) {
        uint32_t rune;
        unsigned n = utf8_decode(s + i, len - i, &rune);
        if (!n)
            return false;
        i += n;
        if (!name && (rune == '.' || rune == '/')) {
            if (!content || (rune == '/' && !dotted))
                return false;
            dotted = true;
            name = rune == '/';
            content = false;
        } else {
            if (rune != '-' && !(name && rune == '/') && !letter_or_number(rune))
                return false;
            content = true;
        }
    }
    return name && content;
}

static const char *validate_app_caps(const char *value, char *detail, size_t cap)
{
    if (!*value)
        return NULL;
    for (;;) {
        const char *comma = strchr(value, ',');
        const char *word = value;
        size_t len = trim_space(&word, comma ? (size_t)(comma - value) : strlen(value));
        if (!valid_app_cap(word, len)) {
            size_t n = flag_quote_bytes(detail, cap, word, len);
            if (n < cap)
                fmt_copy(detail + n, cap - n,
                         " does not match the form {domain}/{name}, where domain must be "
                         "a fully qualified domain name");
            return detail;
        }
        if (!comma)
            return NULL;
        value = comma + 1;
    }
}

static const char *const conflicts[] = {"skip", "overwrite", "rename"};

void cli_completion_conflicts(const char *prefix)
{
    size_t len = strlen(prefix);
    for (unsigned i = 0; i < sizeof conflicts / sizeof conflicts[0]; i++)
        if (!strncmp(conflicts[i], prefix, len))
            fd_printf_stdout("%s\n", conflicts[i]);
}

/* Go strings.ToLower has two non-ASCII runes that can match these choices. */
static const char *conflict_word(const char *value)
{
    size_t len = strlen(value), used = 0;
    char lower[sizeof "overwrite"];
    for (size_t i = 0; i < len;) {
        uint32_t rune;
        unsigned n = utf8_decode((const uint8_t *)value + i, len - i, &rune);
        if (!n || used == sizeof lower - 1)
            return NULL;
        if (rune == 0x130)
            rune = 'i';
        else if (rune == 0x212a)
            rune = 'k';
        if (rune >= 128)
            return NULL;
        lower[used++] = ascii_to_lower((char)rune);
        i += n;
    }
    lower[used] = 0;
    for (unsigned i = 0; i < sizeof conflicts / sizeof conflicts[0]; i++)
        if (!strcmp(lower, conflicts[i]))
            return conflicts[i];
    return NULL;
}

static const char *validate_conflict(const char **value, char *detail, size_t cap)
{
    if (!**value)
        return NULL;
    const char *choice = conflict_word(*value);
    if (choice) {
        *value = choice;
        return NULL;
    }
    size_t n = flag_quote(detail, cap, *value);
    if (n < cap)
        fmt_copy(detail + n, cap - n, " is not one of (skip|overwrite|rename)");
    return detail;
}

const char *cli_completion_validate_flag(const char *name, size_t len, const char **value,
                                         char *detail, size_t cap)
{
    if (len == sizeof "accept-app-caps" - 1 && !memcmp(name, LIT("accept-app-caps")))
        return validate_app_caps(*value, detail, cap);
    if (len == sizeof "conflict" - 1 && !memcmp(name, LIT("conflict")))
        return validate_conflict(value, detail, cap);
    if (len == sizeof "service" - 1 && !memcmp(name, LIT("service")) && **value &&
        cli_service_name_valid(*value)) {
        size_t n = fmt_copy(detail, cap, "invalid service name: ");
        if (n < cap)
            flag_quote(detail + n, cap - n, *value);
        return detail;
    }
    return NULL;
}

/* time.ParseDuration, for duration flags and duration fields given as text. */
#include "base/flag_duration.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int digit(char c)
{
    return ascii_is_digit(c);
}

/* Go time.leadingFraction stops collecting digits at this precision limit. */
static uint64_t duration_fraction(const char *s, const char *end, uint64_t unit)
{
    uint64_t digits = 0;
    double scale = 1;
    for (; s < end && digits <= INT64_MAX / 10; s++) {
        uint64_t next = digits * 10 + (unsigned)(*s - '0');
        if (next > (uint64_t)INT64_MAX + 1)
            break;
        digits = next;
        scale *= 10;
    }
    return (uint64_t)((double)digits * ((double)unit / scale));
}

static int parse_duration(const char *s, int64_t *ns, const char **bad_unit, size_t *bad_len)
{
    static const struct {
        const char *unit;
        uint64_t ns;
    } units[] = {
        {"ns", 1},       {"us", 1000},         {"\xc2\xb5s", 1000},   {"\xce\xbcs", 1000},
        {"ms", 1000000}, {"s", 1000000000ull}, {"m", 60000000000ull}, {"h", 3600000000000ull},
    };
    int negative = *s == '-';
    if (*s == '-' || *s == '+')
        s++;
    if (!strcmp(s, "0")) {
        *ns = 0;
        return 0;
    }
    if (!*s)
        return -1;
    uint64_t total = 0, limit = (uint64_t)INT64_MAX + 1;
    while (*s) {
        uint64_t whole = 0;
        const char *start = s, *fraction = s, *fraction_end = s;
        for (; digit(*s); s++) {
            unsigned d = (unsigned)(*s - '0');
            if (whole > (limit - d) / 10)
                return -1;
            whole = whole * 10 + d;
        }
        if (*s == '.') {
            for (fraction = ++s; digit(*s); s++) {
            }
            fraction_end = s;
        }
        if (s == start || (s == start + 1 && *start == '.'))
            return -1;
        const char *unit = s;
        while (*s && *s != '.' && !digit(*s))
            s++;
        size_t len = (size_t)(s - unit), i = 0;
        while (i < sizeof units / sizeof units[0] &&
               (strlen(units[i].unit) != len || memcmp(units[i].unit, unit, len) != 0))
            i++;
        if (i == sizeof units / sizeof units[0]) {
            *bad_unit = unit;
            *bad_len = len;
            return -1;
        }
        uint64_t u = units[i].ns;
        if (whole > limit / u)
            return -1;
        uint64_t term = whole * u;
        if (fraction < fraction_end)
            term += duration_fraction(fraction, fraction_end, u);
        if (term > limit - total)
            return -1;
        total += term;
    }
    if (total > (uint64_t)INT64_MAX && !negative)
        return -1;
    if (total > (uint64_t)INT64_MAX)
        *ns = INT64_MIN;
    else
        *ns = negative ? -(int64_t)total : (int64_t)total;
    return 0;
}

int flag_duration_parse(const char *s, int64_t *ns)
{
    const char *bad_unit;
    size_t bad_len;
    return parse_duration(s, ns, &bad_unit, &bad_len);
}

/* Go's time.quote escapes non-ASCII bytes and control bytes below space as hex. */
static size_t quote(char *out, size_t cap, const char *s, size_t len)
{
    size_t n = fmt_copy(out, cap, "\"");
    for (size_t i = 0; i < len && n + 5 < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < ' ' || c >= 128)
            n += fmt(out + n, cap - n, "\\x%02x", (unsigned)c);
        else {
            if (c == '"' || c == '\\')
                out[n++] = '\\';
            out[n++] = (char)c;
        }
    }
    if (n < cap)
        n += fmt_copy(out + n, cap - n, "\"");
    return n;
}

int flag_duration_parse_error(const char *s, int64_t *ns, char *out, size_t cap)
{
    const char *bad_unit = NULL;
    size_t bad_len = 0;
    if (!parse_duration(s, ns, &bad_unit, &bad_len))
        return 0;
    const char *reason = "time: invalid duration ";
    if (bad_unit)
        reason = bad_len ? "time: unknown unit " : "time: missing unit in duration ";
    size_t n = fmt_copy(out, cap, reason);
    if (bad_unit && bad_len && n < cap) {
        n += quote(out + n, cap - n, bad_unit, bad_len);
        if (n < cap)
            n += fmt_copy(out + n, cap - n, " in duration ");
    }
    if (n < cap)
        quote(out + n, cap - n, s, strlen(s));
    return -1;
}

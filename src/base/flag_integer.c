/* strconv.ParseInt/ParseUint, base 0 and 64 bits, for Go-compatible CLI flags. */
#include "base/flag_integer.h"
#include "base/ascii.h"
#include "base/parse.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

const char *flag_integer_parse_u64(const char *s, uint64_t *out)
{
    if (!*s)
        return "parse error";
    unsigned base = 10;
    int previous = 0, bad_underscore = 0;
    if (*s == '0') {
        base = 8;
        previous = 1;
        s++;
        if (*s && s[1]) {
            unsigned c = (unsigned char)*s | 32;
            if (c == 'x' || c == 'o' || c == 'b') {
                if (c == 'x')
                    base = 16;
                else if (c == 'b')
                    base = 2;
                s++;
            }
        }
    }
    uint64_t number = 0;
    for (; *s; s++) {
        unsigned c = (unsigned char)*s;
        if (c == '_') {
            bad_underscore |= !previous;
            previous = 0;
            continue;
        }
        unsigned digit = base;
        if (ascii_is_digit(c))
            digit = c - '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f')
            digit = (c | 32) - 'a' + 10;
        if (digit >= base)
            return "parse error";
        if (number > (UINT64_MAX - digit) / base)
            return "value out of range";
        number = number * base + digit;
        previous = 1;
    }
    /* Go checks underscore placement after accumulation, including overflow. */
    if (!previous || bad_underscore)
        return "parse error";
    *out = number;
    return NULL;
}

const char *flag_integer_parse_i64(const char *s, int64_t *out)
{
    int negative = *s == '-';
    if (*s == '+' || negative)
        s++;
    uint64_t number;
    const char *error = flag_integer_parse_u64(s, &number);
    if (error)
        return error;
    if (number > (uint64_t)INT64_MAX + (unsigned)negative)
        return "value out of range";
    if (number == UINT64_C(1) << 63)
        *out = INT64_MIN;
    else if (negative)
        *out = -(int64_t)number;
    else
        *out = (int64_t)number;
    return NULL;
}

const char *flag_integer_atoi(const char *s, int64_t *out)
{
    const char *digits = s + (*s == '+' || *s == '-');
    size_t n = strlen(digits);
    uint64_t magnitude;
    int negative = *s == '-';
    if (parse_u64(digits, n, 10, &magnitude) ||
        magnitude > (uint64_t)INT64_MAX + (uint64_t)negative)
        return n && strspn(digits, "0123456789") == n ? "value out of range" : "invalid syntax";
    *out = negative ? (int64_t)(0 - magnitude) : (int64_t)magnitude;
    return NULL;
}

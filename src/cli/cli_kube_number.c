/* The shortest decimal round-tripping to the JSON bridge's float32 or float64. */
#define _GNU_SOURCE
#include "cli/cli_kube_number.h"
#include "base/fmt.h"
#include "base/parse.h"
#include <float.h>
#include <locale.h>
#include <math.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct decimal {
    uint64_t digits;
    int power;
};

static char *exact_digits(double number, int *offset)
{
    int power;
    uint64_t fraction = (uint64_t)ldexp(frexp(number, &power), DBL_MANT_DIG);
    power -= DBL_MANT_DIG;
    while (power < 0 && !(fraction & 1)) {
        fraction >>= 1;
        ++power;
    }
    unsigned char bytes[8];
    for (size_t i = sizeof bytes; i; i--, fraction >>= 8)
        bytes[i - 1] = (unsigned char)fraction;
    BIGNUM *n = BN_bin2bn(bytes, sizeof bytes, NULL);
    if (!n)
        return NULL;
    *offset = power < 0 ? power : 0;
    int ok = 1;
    if (power >= 0)
        ok = BN_lshift(n, n, power);
    else {
        /* Each missing factor of 2 becomes a factor of 5 and a decimal place. */
        const BN_ULONG pow5_13 = 1220703125;
        while (power <= -13 && ok) {
            ok = BN_mul_word(n, pow5_13);
            power += 13;
        }
        BN_ULONG factor = 1;
        for (; power < 0; power++)
            factor *= 5;
        ok = ok && BN_mul_word(n, factor);
    }
    char *text = ok ? BN_bn2dec(n) : NULL;
    BN_free(n);
    return text;
}

static int round_up(const char *suffix, uint64_t prefix)
{
    if (*suffix != '5')
        return *suffix > '5';
    do {
        ++suffix;
    } while (*suffix == '0');
    return *suffix || (prefix & 1);
}

/* These call sites pass validated ASCII decimal text. Select the C decimal point
 * explicitly so this routine also works if another CLI dependency sets a locale. */
static double parse_decimal(const char *text, int precision)
{
    void *locale = newlocale(LC_NUMERIC_MASK, "C", NULL);
    if (!locale)
        return NAN;
    double number =
        precision == FLT_MANT_DIG ? strtof_l(text, NULL, locale) : strtod_l(text, NULL, locale);
    freelocale(locale);
    return number;
}

double cli_kube_number_parse(const char *text)
{
    return parse_decimal(text, DBL_MANT_DIG);
}

static int roundtrips(double number, struct decimal parts, int precision)
{
    char candidate[KUBE_NUMBER_CAP];
    fmt(candidate, sizeof candidate, "%llue%d", (unsigned long long)parts.digits, parts.power);
    return parse_decimal(candidate, precision) == number;
}

static int shortest(double number, int precision, struct decimal *result)
{
    int offset;
    char *exact = exact_digits(number, &offset);
    if (!exact)
        return 0;
    int length = (int)strlen(exact), limit = precision == FLT_MANT_DIG ? 9 : 17;
    uint64_t prefix = 0;
    int ok = 0;
    for (int i = 0; i < length && i < limit; i++) {
        prefix = 10 * prefix + (unsigned)(exact[i] - '0');
        unsigned up = round_up(exact + i + 1, prefix);
        struct decimal parts = {prefix + up, offset + length - i - 1};
        ok = roundtrips(number, parts, precision);
        if (!ok && exact[i + 1]) {
            /* A power of two has unequal margins on its two sides. */
            parts.digits = prefix + !up;
            ok = roundtrips(number, parts, precision);
        }
        if (ok) {
            while (!(parts.digits % 10)) {
                parts.digits /= 10;
                ++parts.power;
            }
            *result = parts;
            break;
        }
    }
    OPENSSL_free(exact);
    return ok;
}

static void fixed(char *out, const char *digits, int length, int point)
{
    if (point <= 0) {
        *out++ = '0';
        *out++ = '.';
        memset(out, '0', (size_t)-point);
        memcpy(out - point, digits, (size_t)length + 1);
    } else if (point < length) {
        memcpy(out, digits, (size_t)point);
        out[point] = '.';
        memcpy(out + point + 1, digits + point, (size_t)(length - point) + 1);
    } else {
        memcpy(out, digits, (size_t)length);
        memset(out + length, '0', (size_t)(point - length));
        out[point] = 0;
    }
}

static int format_number(char out[KUBE_NUMBER_CAP], double number, int precision)
{
    if (!isfinite(number)) {
        fmt_copy(out, KUBE_NUMBER_CAP, isnan(number) ? ".nan" : number < 0 ? "-.inf" : ".inf");
        return 1;
    }
    if (!number) {
        fmt_copy(out, KUBE_NUMBER_CAP, signbit(number) && precision == FLT_MANT_DIG ? "-0" : "0");
        return 1;
    }

    int neg = number < 0;
    double magnitude = neg ? -number : number;
    struct decimal d;
    if (!shortest(magnitude, precision, &d))
        return 0;
    char digits[18];
    int length = (int)fmt(digits, sizeof digits, "%llu", (unsigned long long)d.digits);
    int point = length + d.power;
    if (neg)
        *out++ = '-';
    /* JSONToYAML reads an integral JSON number back as int or uint if it fits. */
    if (precision == DBL_MANT_DIG && d.power >= 0 && point <= 20) {
        uint64_t integer;
        fixed(out, digits, length, point);
        if (!parse_u64(out, (size_t)point, 10, &integer) &&
            (!neg || integer <= (uint64_t)INT64_MAX + 1))
            return 1;
    }
    if (point >= -3 && point <= 6)
        fixed(out, digits, length, point);
    else {
        int exponent = point - 1;
        fmt(out, KUBE_NUMBER_CAP - (size_t)neg, "%c%s%se%c%02u", digits[0], length > 1 ? "." : "",
            digits + 1, exponent < 0 ? '-' : '+', (unsigned)(exponent < 0 ? -exponent : exponent));
    }
    return 1;
}

int cli_kube_number_key(char out[KUBE_NUMBER_CAP], double number)
{
    return format_number(out, (float)number, FLT_MANT_DIG);
}

int cli_kube_number_value(char out[KUBE_NUMBER_CAP], double number)
{
    if (number >= -0x1p53 && number <= 0x1p53 && number == (double)(int64_t)number) {
        fmt(out, KUBE_NUMBER_CAP, "%lld", (long long)(int64_t)number);
        return 1;
    }
    return format_number(out, number, DBL_MANT_DIG);
}

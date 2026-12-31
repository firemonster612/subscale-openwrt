/* Small bounded formatter shared by logging, CLI output and protocol writers. */
#define _POSIX_C_SOURCE 200809L
#include "base/fmt.h"
#include "base/ascii.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static void put(char *dst, size_t cap, size_t *n, char c)
{
    if (*n < cap && cap - *n > 1)
        dst[*n] = c;
    (*n)++;
}

static int decimal_field(const char **f)
{
    int value = 0;
    while (ascii_is_digit(**f)) {
        int digit = *(*f)++ - '0';
        value = value > (INT_MAX - digit) / 10 ? INT_MAX : value * 10 + digit;
    }
    return value;
}

static void padding(char *dst, size_t cap, size_t *n, size_t count, char c)
{
    if (*n < cap && cap - *n > 1) {
        size_t room = cap - *n - 1;
        memset(dst + *n, c, count < room ? count : room);
    }
    *n += count;
}

/* The C type of a conversion's argument, from its length modifier. */
enum length {
    LENGTH_INT,       /* none */
    LENGTH_LONG,      /* l */
    LENGTH_LONG_LONG, /* ll */
    LENGTH_SIZE       /* z: size_t, or ptrdiff_t for %d */
};
static enum length length_modifier(const char **f)
{
    if (**f == 'z') {
        ++*f;
        return LENGTH_SIZE;
    }
    if (**f != 'l')
        return LENGTH_INT;
    if (*++*f != 'l')
        return LENGTH_LONG;
    ++*f;
    return LENGTH_LONG_LONG;
}

/* Writes value in base 10 or 16 (upper case for %X) right-aligned in digits; returns how
 * many digits it wrote, at most 20, which is every digit of a 64-bit value in base 10. */
static size_t number_text(char digits[20], uint64_t value, char conversion)
{
    unsigned base = conversion == 'x' || conversion == 'X' ? 16 : 10;
    unsigned hex_start = conversion == 'X' ? 'A' : 'a';
    size_t count = 0;
    do {
        unsigned d = (unsigned)(value % base);
        digits[20 - ++count] = (char)(d < 10 ? '0' + d : hex_start + d - 10);
        value /= base;
    } while (value && count < 20);
    return count;
}

size_t vfmt(char *dst, size_t cap, const char *f, va_list ap)
{
    size_t n = 0;
    while (*f) {
        if (*f++ != '%') {
            put(dst, cap, &n, f[-1]);
            continue;
        }
        int left = 0, zero = 0, width = 0, precision = -1;
        while (*f == '-' || *f == '0') {
            if (*f++ == '-')
                left = 1;
            else
                zero = 1;
        }
        width = decimal_field(&f);
        if (*f == '*') {
            width = va_arg(ap, int);
            f++;
            if (width < 0) {
                left = 1;
                width = width == INT_MIN ? INT_MAX : -width;
            }
        }
        if (*f == '.') {
            f++;
            if (*f == '*') {
                precision = va_arg(ap, int);
                f++;
            } else
                precision = decimal_field(&f);
        }
        enum length length = length_modifier(&f);
        char c = *f;
        if (!c)
            break;
        f++;
        char digits[20], single = c;
        const char *s = &single;
        size_t count = 1;
        int negative = 0, numeric = c == 'd' || c == 'u' || c == 'x' || c == 'X';
        if (c == 's') {
            s = va_arg(ap, const char *);
            count = 0;
            while ((precision < 0 || count < (size_t)precision) && s[count])
                count++;
        } else if (c == 'c')
            single = (char)va_arg(ap, int);
        else if (numeric) {
            uint64_t value;
            switch (length) {
            case LENGTH_SIZE:
                value = c == 'd' ? (uint64_t)va_arg(ap, ptrdiff_t) : va_arg(ap, size_t);
                break;
            case LENGTH_LONG_LONG:
                value = c == 'd' ? (uint64_t)va_arg(ap, long long) : va_arg(ap, unsigned long long);
                break;
            case LENGTH_LONG:
                value = c == 'd' ? (uint64_t)va_arg(ap, long) : va_arg(ap, unsigned long);
                break;
            default:
                value = c == 'd' ? (uint64_t)va_arg(ap, int) : va_arg(ap, unsigned);
                break;
            }
            negative = c == 'd' && value > INT64_MAX;
            if (negative)
                value = 0 - value;
            count = number_text(digits, value, c);
            s = digits + sizeof digits - count;
        }
        size_t used = count + (size_t)negative;
        size_t pad = (size_t)width > used ? (size_t)width - used : 0;
        zero = zero && numeric && !left;
        if (!left && !zero)
            padding(dst, cap, &n, pad, ' ');
        if (negative)
            put(dst, cap, &n, '-');
        if (zero)
            padding(dst, cap, &n, pad, '0');
        for (size_t i = 0; i < count; i++)
            put(dst, cap, &n, s[i]);
        if (left)
            padding(dst, cap, &n, pad, ' ');
    }
    if (cap)
        dst[n < cap ? n : cap - 1] = 0;
    return n;
}

size_t fmt(char *dst, size_t cap, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    size_t n = vfmt(dst, cap, f, ap);
    va_end(ap);
    return n;
}
size_t fmt_copy(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (cap) {
        size_t kept = n < cap ? n : cap - 1;
        memmove(dst, src, kept);
        dst[kept] = 0;
    }
    return n;
}

int write_all(int fd, const void *p, size_t n)
{
    const char *s = p;
    while (n) {
        ssize_t written = write(fd, s, n);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return -1;
        s += written;
        n -= (size_t)written;
    }
    return 0;
}

/* fd_printf's buffer: its text is cut at FD_PRINTF_MAX - 1 bytes. */
enum {
    FD_PRINTF_MAX = 1024
};
static void vfd_printf(int fd, const char *f, va_list ap)
{
    char buf[FD_PRINTF_MAX];
    size_t n = vfmt(buf, sizeof buf, f, ap);
    write_all(fd, buf, n < sizeof buf ? n : sizeof buf - 1);
}
void fd_printf(int fd, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    vfd_printf(fd, f, ap);
    va_end(ap);
}
void fd_printf_stdout(const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    vfd_printf(1, f, ap);
    va_end(ap);
}

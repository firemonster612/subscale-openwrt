/* Bounded integer and text formatting without stdio, and the text of keys and Go times. */
#ifndef SUBSCALE_FMT_H
#define SUBSCALE_FMT_H
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

/* A macro's value as a string literal, so a number is written once: FMT_TEXT(LIMIT). */
#define FMT_TEXT(x) FMT_TEXT_(x)
#define FMT_TEXT_(x) #x
/* snprintf semantics for integer/text conversions, static or * widths,
 * string precision and padding. Literal fields saturate at INT_MAX. The directives are a
 * subset of printf's, so the compiler checks arguments against printf's rules. */
size_t vfmt(char *dst, size_t cap, const char *f, va_list ap) __attribute__((format(printf, 3, 0)));
size_t fmt(char *dst, size_t cap, const char *f, ...) __attribute__((format(printf, 3, 4)));
/* fmt_copy(dst, cap, src) without the format; src may overlap dst. */
size_t fmt_copy(char *dst, size_t cap, const char *src);
/* Like log_printf without the newline, to any fd; the text is cut at 1023 bytes. */
void fd_printf(int fd, const char *f, ...) __attribute__((format(printf, 2, 3)));
/* fd_printf(1, ...). */
void fd_printf_stdout(const char *f, ...) __attribute__((format(printf, 1, 2)));
/* Writes all n bytes, retrying short writes and EINTR. Returns 0 or -1. */
int write_all(int fd, const void *p, size_t n);
/* prefix, then the 32-byte key as 64 lowercase hex digits, NUL-terminated. */
void fmt_key(char *out, const char *prefix, const uint8_t key[32]);
/* Go's time.RFC3339Nano for a Unix time shown at a fixed UTC offset in minutes. */
size_t fmt_time(char *dst, size_t cap, int64_t unix_sec, uint32_t nsec, int offset_min);
/* Host timezone offset in seconds at the given instant. Falls back to zero on failure. */
int fmt_time_local_offset(int64_t unix_sec);
/* RFC3339Nano with the host timezone offset at the given instant. */
size_t fmt_time_local(char *dst, size_t cap, int64_t unix_sec, uint32_t nsec);
/* Go's time.Duration.String ("1h2m3.5s", "1.5ms", "0s"); FMT_DURATION_MAX holds any. */
enum {
    FMT_DURATION_MAX = 32
};
size_t fmt_duration(char *dst, size_t cap, int64_t ns);
#endif

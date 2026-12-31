/* log_printf: bounded lines to stderr, with the logtail tap and its forwarder. */
#ifndef SUBSCALE_LOG_H
#define SUBSCALE_LOG_H
#include <stddef.h>

/* A log_printf line with its newline: the text is cut at LOG_LINE_MAX - 1 bytes. */
enum {
    LOG_LINE_MAX = 1024
};
/* Writes to stderr with a trailing newline. */
void log_printf(const char *f, ...) __attribute__((format(printf, 1, 2)));
/* Receives every log_printf line, newline included, after it reaches stderr. Logtail sets it,
 * and tests capture lines with it in every build. */
typedef void log_tap_fn(const char *line, size_t n);
void log_printf_tap(log_tap_fn *tap);
#ifndef UTS_OMIT_LOGTAIL
/* In a forked child: while a tap is set, each line goes to fd (a SOCK_SEQPACKET socket)
 * as one message instead, without blocking, for the parent to log_printf_relay. */
void log_printf_forward(int fd);
/* Hands a forwarded line, newline included, to the tap; it already reached stderr. */
void log_printf_relay(const char *line, size_t n);
#else
static inline void log_printf_forward(int fd)
{
    (void)fd;
}
static inline void log_printf_relay(const char *line, size_t n)
{
    (void)line;
    (void)n;
}
#endif
#endif

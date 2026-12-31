/* log_printf: one bounded line to stderr, and the tap that also receives it. */
#define _POSIX_C_SOURCE 200809L
#include "base/log.h"
#include "base/feature.h"
#include "base/fmt.h"
#include <stdarg.h>
#include <stddef.h>
#include <sys/socket.h>

static log_tap_fn *log_tap;
static int log_printf_forward_fd = -1;
void log_printf_tap(log_tap_fn *tap)
{
    log_tap = tap;
}
#ifndef UTS_OMIT_LOGTAIL
void log_printf_forward(int fd)
{
    log_printf_forward_fd = fd;
}
void log_printf_relay(const char *line, size_t n)
{
    if (log_tap)
        log_tap(line, n);
}
#endif

void log_printf(const char *f, ...)
{
    char line[LOG_LINE_MAX];
    va_list ap;
    va_start(ap, f);
    size_t n = vfmt(line, sizeof line, f, ap);
    va_end(ap);
    if (n >= sizeof line)
        n = sizeof line - 1;
    line[n++] = '\n';
    write_all(2, line, n);
    if (UTS_HAS_LOGTAIL && log_tap && log_printf_forward_fd >= 0)
        (void)send(log_printf_forward_fd, line, n, MSG_DONTWAIT | MSG_NOSIGNAL);
    else if (log_tap)
        log_tap(line, n);
}

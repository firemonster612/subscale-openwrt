/* Write complete prefixed diagnostic lines.
 * After doctor/ and feature/doctor, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "doctor/doctor_internal.h"
#include <stdarg.h>
#include <stddef.h>

void doctor_printf(const struct doctor_log *l, const char *f, ...)
{
    char line[LOG_LINE_MAX];
    size_t n = fmt_copy(line, sizeof line, l->prefix);
    va_list ap;
    va_start(ap, f);
    if (n < sizeof line)
        vfmt(line + n, sizeof line - n, f, ap);
    va_end(ap);
    l->fn(l->ctx, line);
}

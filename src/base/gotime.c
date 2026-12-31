/* RFC3339Nano times, read by MapResponse scalars, SSH rule expiry, ACME order expiry and saved
 * profile ordering.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/gotime.h"
#include "base/ascii.h"
#include "base/calendar.h"
#include "base/fmt.h"
#include "base/parse.h"
#include <stddef.h>
#include <stdint.h>

/* RFC3339Nano, preserving offsets. Go accepts comma as a fractional separator. */
int gotime_parse(struct gotime *t, const char *s, size_t n)
{
    if (n < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':')
        return -1;
    uint64_t y, mon, d, h, min, sec;
    if (parse_u64(s, 4, 10, &y) || parse_u64(s + 5, 2, 10, &mon) || parse_u64(s + 8, 2, 10, &d) ||
        parse_u64(s + 11, 2, 10, &h) || parse_u64(s + 14, 2, 10, &min) ||
        parse_u64(s + 17, 2, 10, &sec))
        return -1;
    if (mon < 1 || mon > 12 || d < 1 || d > calendar_month_days((int64_t)y, (unsigned)mon) ||
        h > 23 || min > 59 || sec > 59)
        return -1;
    size_t i = 19;
    uint32_t ns = 0, place = 100000000;
    if (s[i] == '.' || s[i] == ',') {
        i++;
        size_t start = i;
        while (i < n && ascii_is_digit(s[i])) {
            if (place) {
                ns += (s[i] - '0') * place;
                place /= 10;
            }
            i++;
        }
        if (i == start)
            return -1;
    }
    int offset = 0;
    if (i < n && s[i] == 'Z')
        i++;
    else {
        if (n - i != 6 || (s[i] != '+' && s[i] != '-') || s[i + 3] != ':')
            return -1;
        uint64_t oh, om;
        if (parse_u64(s + i + 1, 2, 10, &oh) || parse_u64(s + i + 4, 2, 10, &om))
            return -1;
        if (oh > 23 || om > 59)
            return -1;
        offset = (int)(oh * 60 + om) * (s[i] == '-' ? -1 : 1);
        i += 6;
    }
    if (i != n)
        return -1;
    int64_t days = calendar_days((int64_t)y, (unsigned)mon, (unsigned)d);
    *t = (struct gotime){days * 86400 + (int64_t)(h * 3600 + min * 60 + sec) -
                             (int64_t)offset * 60 + GO_UNIX_OFFSET,
                         ns, (int16_t)offset, 1};
    return 0;
}

size_t gotime_format(char *dst, size_t cap, const struct gotime *t)
{
    return fmt_time(dst, cap, t->sec - GO_UNIX_OFFSET, t->nsec, t->offset);
}

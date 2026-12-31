/* Go's RFC3339Nano timestamp format. */
#define _GNU_SOURCE
#include "base/calendar.h"
#include "base/fmt.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

size_t fmt_time(char *dst, size_t cap, int64_t unix_sec, uint32_t nsec, int offset_min)
{
    int64_t local = unix_sec + (int64_t)offset_min * 60;
    int64_t days = (local >= 0 ? local : local - 86399) / 86400, sod = local - days * 86400;
    struct calendar_date date = calendar_date_of(days);
    size_t n =
        fmt(dst, cap, "%04lld-%02u-%02uT%02u:%02u:%02u", (long long)date.year, date.month, date.day,
            (unsigned)(sod / 3600), (unsigned)(sod / 60 % 60), (unsigned)(sod % 60));
    if (nsec) { /* RFC3339Nano drops trailing zeros */
        char frac[11];
        size_t len = fmt(frac, sizeof frac, ".%09u", (unsigned)nsec);
        while (frac[len - 1] == '0')
            len--;
        frac[len] = 0;
        n += fmt_copy(dst + (n < cap ? n : cap), n < cap ? cap - n : 0, frac);
    }
    if (!offset_min)
        return n + fmt(dst + (n < cap ? n : cap), n < cap ? cap - n : 0, "Z");
    unsigned off = (unsigned)(offset_min < 0 ? -offset_min : offset_min);
    return n +
        fmt(dst + (n < cap ? n : cap), n < cap ? cap - n : 0, "%c%02u:%02u",
            offset_min < 0 ? '-' : '+', off / 60, off % 60);
}

int fmt_time_local_offset(int64_t unix_sec)
{
    time_t sec = (time_t)unix_sec;
    struct tm local;
    return localtime_r(&sec, &local) ? (int)local.tm_gmtoff : 0;
}

size_t fmt_time_local(char *dst, size_t cap, int64_t unix_sec, uint32_t nsec)
{
    return fmt_time(dst, cap, unix_sec, nsec, fmt_time_local_offset(unix_sec) / 60);
}

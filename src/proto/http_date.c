/* Format IMF-fixdate and parse the three HTTP date forms Go's http.ParseTime accepts. */
#define _POSIX_C_SOURCE 200809L
#include "proto/http_date.h"
#include "base/calendar.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static const char http_date_months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

int http_date_format(char out[30], int64_t unix_sec)
{
    time_t now = (time_t)unix_sec;
    struct tm utc;
    if (!gmtime_r(&now, &utc))
        return -1;
    static const char days[] = "SunMonTueWedThuFriSat";
    return fmt(out, 30, "%.*s, %02d %.*s %04d %02d:%02d:%02d GMT", 3,
               days + 3 * (size_t)utc.tm_wday, utc.tm_mday, 3,
               http_date_months + 3 * (size_t)utc.tm_mon, utc.tm_year + 1900, utc.tm_hour,
               utc.tm_min, utc.tm_sec) == 29
        ? 0
        : -1;
}
int http_date_parse(const char *s, size_t n, int64_t *out)
{
    const char *day, *month, *year, *clock;
    size_t day_digits = 2, year_digits = 4;
    const char *comma = memchr(s, ',', n);
    if (comma) {
        /* IMF-fixdate "Sun, 06 Nov 1994 08:49:37 GMT" or RFC 850 "Sunday, 06-Nov-94 ...". */
        size_t at = (size_t)(comma - s) + 2;
        if (at > n || comma[1] != ' ')
            return -1;
        day = s + at;
        size_t len = n - at;
        if (len != 22 && len != 24)
            return -1;
        char sep = len == 22 ? '-' : ' ';
        if (day[2] != sep || day[6] != sep)
            return -1;
        year_digits = len == 22 ? 2 : 4;
        month = day + 3;
        year = day + 7;
        clock = year + year_digits + 1;
        if (clock[-1] != ' ' || memcmp(clock + 8, LIT(" GMT")) != 0)
            return -1;
    } else {
        /* asctime "Sun Nov  6 08:49:37 1994", with one or two day digits. */
        if ((n != 23 && n != 24) || s[3] != ' ' || s[7] != ' ')
            return -1;
        month = s + 4;
        day = s + 8 + (s[8] == ' ');
        year = s + n - 4;
        clock = year - 9;
        if (clock[-1] != ' ' || year[-1] != ' ')
            return -1;
        day_digits = (size_t)(clock - day - 1);
    }
    unsigned mo = 0;
    while (mo < 12 && memcmp(http_date_months + 3 * (size_t)mo, month, 3) != 0)
        mo++;
    uint64_t d, y, h, m, sec;
    if (mo == 12 || clock[2] != ':' || clock[5] != ':' || parse_u64(day, day_digits, 10, &d) ||
        parse_u64(year, year_digits, 10, &y) || parse_u64(clock, 2, 10, &h) ||
        parse_u64(clock + 3, 2, 10, &m) || parse_u64(clock + 6, 2, 10, &sec) || h > 23 || m > 59 ||
        sec > 59)
        return -1;
    if (year_digits == 2)
        y += y >= 69 ? 1900 : 2000;
    if (!d || d > calendar_month_days((int64_t)y, mo + 1))
        return -1;
    *out =
        calendar_days((int64_t)y, mo + 1, (unsigned)d) * 86400 + (int64_t)(h * 3600 + m * 60 + sec);
    return 0;
}

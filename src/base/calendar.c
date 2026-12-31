/* Proleptic Gregorian calendar arithmetic. */
#include "base/calendar.h"
#include <stdint.h>

/* Days since 1970-01-01, after Howard Hinnant's days_from_civil. */
int64_t calendar_days(int64_t year, unsigned month, unsigned day)
{
    year -= month <= 2;
    int64_t era = (year >= 0 ? year : year - 399) / 400;
    unsigned yoe = (unsigned)(year - era * 400);
    unsigned doy = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1;
    return era * 146097 + (int64_t)yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

unsigned calendar_month_days(int64_t year, unsigned month)
{
    if (month == 2)
        return 28 + (!(year % 4) && (year % 100 || !(year % 400)));
    return 30 + ((month + (month > 7)) & 1);
}

/* After Howard Hinnant's civil_from_days. */
struct calendar_date calendar_date_of(int64_t days)
{
    days += 719468;
    int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    unsigned doe = (unsigned)(days - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    struct calendar_date d = {.day = doy - (153 * mp + 2) / 5 + 1,
                              .month = mp < 10 ? mp + 3 : mp - 9};
    d.year = yoe + era * 400 + (d.month <= 2);
    return d;
}

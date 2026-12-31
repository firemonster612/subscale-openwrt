/* The proleptic Gregorian calendar, for any year, counted in days since 1970-01-01. */
#ifndef SUBSCALE_CALENDAR_H
#define SUBSCALE_CALENDAR_H
#include <stdint.h>

/* A date; month is 1 to 12. */
struct calendar_date {
    int64_t year;
    unsigned month, day;
};
int64_t calendar_days(int64_t year, unsigned month, unsigned day);
struct calendar_date calendar_date_of(int64_t days);
unsigned calendar_month_days(int64_t year, unsigned month);
#endif

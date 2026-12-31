/* Go's time.Time as tailcfg and the state file carry it: RFC3339Nano text parsed into
 * seconds from the zero Go time, and written back. */
#ifndef SUBSCALE_GOTIME_H
#define SUBSCALE_GOTIME_H
#include <stddef.h>
#include <stdint.h>

/* Seconds since 0001-01-01 UTC, nanoseconds, and the original offset in minutes.
 * present distinguishes a nil time (as a nil LastSeen) from the zero Go time. */
struct gotime {
    int64_t sec;
    uint32_t nsec;
    int16_t offset;
    uint8_t present;
};
/* Seconds from 0001-01-01, the zero Go time, to the Unix epoch. */
#define GO_UNIX_OFFSET INT64_C(62135596800)
/* RFC3339Nano, including fractional seconds and fixed UTC offsets; 0 or -1. */
int gotime_parse(struct gotime *t, const char *s, size_t n);
/* Go's t.Format(time.RFC3339Nano) at t's own offset, as fmt writes: the length, cut to cap. */
size_t gotime_format(char *dst, size_t cap, const struct gotime *t);
#endif

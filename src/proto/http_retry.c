/* Decode bounded HTTP Retry-After seconds and UTC dates for protocol clients. */
#include "proto/http_retry.h"
#include "base/parse.h"
#include "proto/http_date.h"
#include <stddef.h>
#include <stdint.h>

uint64_t http_retry_after(const char *s, size_t n, int64_t now_ms)
{
    uint64_t seconds;
    if (!parse_u64(s, n, 10, &seconds))
        return seconds <= UINT64_MAX / 1000 ? seconds * 1000 : 0;
    /* Like the reference, any form http.ParseTime accepts. Years stay below 10000. */
    int64_t date;
    if (http_date_parse(s, n, &date))
        return 0;
    int64_t date_ms = date * 1000;
    return date_ms > now_ms ? (uint64_t)date_ms - (uint64_t)now_ms : 0;
}

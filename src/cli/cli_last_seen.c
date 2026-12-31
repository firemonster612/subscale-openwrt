/* Format the last-seen age of a peer for CLI output. */
#include "base/fmt.h"
#include "base/gotime.h"
#include "cli/cli_status.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

void cli_last_seen(char *out, size_t cap, const char *when)
{
    struct gotime t;
    out[0] = 0;
    if (gotime_parse(&t, when, strlen(when)) || (!t.sec && !t.nsec))
        return; /* the zero time, as Go's IsZero, or no time at all */
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return;
    int64_t d = now.tv_sec - (t.sec - GO_UNIX_OFFSET);
    if (d < 60)
        d = 60;
    if (d < 3600)
        fmt(out, cap, ", last seen %lldm ago", (long long)(d / 60));
    else if (d < 86400)
        fmt(out, cap, ", last seen %lldh ago", (long long)(d / 3600));
    else
        fmt(out, cap, ", last seen %lldd ago", (long long)(d / 86400));
}

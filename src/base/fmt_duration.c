/* Go's time.Duration.String format. */
#include "base/fmt.h"
#include <stddef.h>
#include <stdint.h>

size_t fmt_duration(char *dst, size_t cap, int64_t ns)
{
    uint64_t value = ns < 0 ? 0 - (uint64_t)ns : (uint64_t)ns, unit = 1000000000;
    const char *suffix = "s";
    char text[FMT_DURATION_MAX];
    size_t n = fmt_copy(text, sizeof text, ns < 0 ? "-" : "");
    if (value && value < unit) {
        if (value >= 1000000) {
            unit = 1000000;
            suffix = "ms";
        } else if (value >= 1000) {
            unit = 1000;
            suffix = "µs";
        } else {
            unit = 1;
            suffix = "ns";
        }
    } else {
        uint64_t seconds = value / unit;
        if (seconds >= 3600)
            n += fmt(text + n, sizeof text - n, "%lluh", (unsigned long long)(seconds / 3600));
        if (seconds >= 60)
            n += fmt(text + n, sizeof text - n, "%llum", (unsigned long long)(seconds / 60 % 60));
        value %= 60 * unit;
    }
    n += fmt(text + n, sizeof text - n, "%llu", (unsigned long long)(value / unit));
    if (value % unit) { /* the fraction without trailing zeros */
        text[n++] = '.';
        for (uint64_t scale = unit / 10; scale; scale /= 10)
            text[n++] = (char)('0' + value % unit / scale % 10);
        while (text[n - 1] == '0')
            n--;
    }
    fmt_copy(text + n, sizeof text - n, suffix);
    return fmt_copy(dst, cap, text);
}

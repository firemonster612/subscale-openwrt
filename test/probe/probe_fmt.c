/* Compare Go's time.Duration.String with fmt_duration. */
#include "base/bytes.h"
#include "base/fmt.h"
#include "probe.h"
#include <stdint.h>

void probe_duration(const struct probe_req *r)
{
    size_t n;
    const uint8_t *data = probe_field(r, "hex", &n);
    if (!data || n != 8) {
        probe_err("invalid");
        return;
    }
    char text[FMT_DURATION_MAX];
    size_t len = fmt_duration(text, sizeof text, (int64_t)be64(data));
    probe_hex((const uint8_t *)text, len);
}

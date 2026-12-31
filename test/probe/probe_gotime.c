/* Parse JSON timestamp text and return its instant, offset and Go spelling. */
#include "base/bytes.h"
#include "base/gotime.h"
#include "probe.h"

void probe_go_time(const struct probe_req *r)
{
    size_t len;
    const uint8_t *text = probe_field(r, "hex", &len);
    struct gotime time;
    if (!text || gotime_parse(&time, (const char *)text, len)) {
        probe_err("invalid");
        return;
    }
    uint8_t out[14 + 40];
    put_be64(out, (uint64_t)(time.sec - GO_UNIX_OFFSET));
    put_be32(out + 8, time.nsec);
    put_be16(out + 12, (uint16_t)time.offset);
    len = gotime_format((char *)out + 14, sizeof out - 14, &time);
    probe_hex(out, 14 + len);
}

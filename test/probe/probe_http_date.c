/* Return the signed Unix seconds parsed from an HTTP date as eight big-endian bytes. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/http_date.h"

void probe_http_date(const struct probe_req *r)
{
    size_t len;
    const uint8_t *text = probe_field(r, "hex", &len);
    int64_t seconds;
    if (!text || http_date_parse((const char *)text, len, &seconds)) {
        probe_err("invalid");
        return;
    }
    uint8_t out[8];
    put_be64(out, (uint64_t)seconds);
    probe_hex(out, sizeof out);
}

/* Compare argv quoting against Go using bounded probe-only storage. */
#include "base/flag_quote.h"
#include "probe.h"

void probe_flag_quote(const struct probe_req *r)
{
    char text[1025], quoted[4 * 1024 + 3];
    if (!probe_text(r, "hex", text, sizeof text)) {
        probe_err("invalid");
        return;
    }
    size_t len = flag_quote(quoted, sizeof quoted, text);
    probe_hex((const uint8_t *)quoted, len);
}

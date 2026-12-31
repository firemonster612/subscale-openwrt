/* Compare login QR images through the same JSON output used by tailscale up. */
#include "cli/cli_qr.h"
#include "probe.h"
#include "proto/json_write.h"

void probe_qr(const struct probe_req *r)
{
    char url[512], out[4096];
    if (!probe_text(r, "hex", url, sizeof url) || !*url) {
        probe_err("invalid");
        return;
    }
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    json_obj(&w);
    cli_qr_json(&w, url);
    json_obj_end(&w);
    probe_hex((const uint8_t *)out, w.len);
}

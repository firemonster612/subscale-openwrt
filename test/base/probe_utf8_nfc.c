/* Compare the Taildrive normalizer with x/text's NFC.String, byte for byte. */
#include "../support/probe_io.h"
#include "base/utf8_nfc.h"

void probe_unicode_nfc(const struct probe_req *r)
{
    uint8_t out[4096];
    size_t len;
    const uint8_t *in = probe_field(r, "hex", &len);
    size_t n = in ? utf8_nfc(out, sizeof out, in, len) : SIZE_MAX;
    if (n == SIZE_MAX)
        probe_err("invalid");
    else
        probe_hex(out, n);
}

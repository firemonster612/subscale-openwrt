/* Raw base32, four base64 encodings and both hex alphabets. */
#include "base/base32.h"
#include "base/base64.h"
#include "base/hex.h"
#include "probe.h"
#include <string.h>

enum {
    CODEC_CAP = 1024
};

void probe_base32(const struct probe_req *r)
{
    size_t n, len;
    const uint8_t *in = probe_field(r, "hex", &n), *kind = probe_fixed(r, "kind", 2);
    char out[CODEC_CAP];
    if (!in || !kind || kind[0] || kind[1] > 1 || n > (sizeof out - 1) * 5 / 8) {
        probe_err("invalid");
        return;
    }
    if (kind[1]) {
        if (base32_decode((uint8_t *)out, sizeof out, (const char *)in, n, &len)) {
            probe_err("invalid");
            return;
        }
    } else {
        base32_encode(out, in, n);
        len = strlen(out);
    }
    probe_hex((const uint8_t *)out, len);
}

void probe_base64(const struct probe_req *r)
{
    size_t n, len;
    const uint8_t *in = probe_field(r, "hex", &n), *kind = probe_fixed(r, "kind", 2);
    char out[CODEC_CAP];
    if (!in || !kind || kind[0] > BASE64_RAW_URL || kind[1] > 1 || n > (sizeof out - 1) / 4 * 3) {
        probe_err("invalid");
        return;
    }
    enum base64_encoding encoding = (enum base64_encoding)kind[0];
    if (kind[1]) {
        if (base64_decode_as((uint8_t *)out, sizeof out, (const char *)in, n, &len, encoding)) {
            probe_err("invalid");
            return;
        }
    } else
        len = base64_encode_as(out, in, n, encoding);
    probe_hex((const uint8_t *)out, len);
}

void probe_hex_codec(const struct probe_req *r)
{
    size_t n;
    const uint8_t *in = probe_field(r, "hex", &n), *kind = probe_fixed(r, "kind", 2);
    char out[CODEC_CAP];
    if (!in || !kind || kind[0] > 1 || kind[1] > 1 ||
        n > (kind[1] ? 2 * sizeof out : (sizeof out - 1) / 2)) {
        probe_err("invalid");
        return;
    }
    if (kind[1]) {
        if (hex_decode((uint8_t *)out, (const char *)in, n)) {
            probe_err("invalid");
            return;
        }
        n /= 2;
    } else {
        if (kind[0])
            hex_encode_upper(out, in, n);
        else
            hex_encode(out, in, n);
        n *= 2;
    }
    probe_hex((const uint8_t *)out, n);
}

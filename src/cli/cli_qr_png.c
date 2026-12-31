/* Encode a reference-sized login QR PNG using the firmware's zlib. */
#include "../../third_party/qrcodegen/qrcodegen.h"
#include "base/base64.h"
#include "base/bytes.h"
#include "cli/cli_qr.h"
#include "cli/cli_qr_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zconf.h>
#include <zlib.h>

static size_t chunk(uint8_t *out, const char type[4], const uint8_t *data, size_t n)
{
    put_be32(out, (uint32_t)n);
    memcpy(out + 4, type, 4);
    if (n)
        memcpy(out + 8, data, n);
    put_be32(out + 8 + n, (uint32_t)crc32(0, out + 4, (uInt)(n + 4)));
    return n + 12;
}

void cli_qr_json(struct json_w *w, const char *url)
{
    const uint8_t *qr = cli_qr_matrix(url);
    if (!qr)
        return;
    /* 128 rows, each a filter byte and sixteen packed 1-bit palette bytes.
     * compress2's default window/memLevel bound zlib heap use to about 270 KiB. */
    uint8_t pixels[128 * 17] = {0}, compressed[2304], png[2400];
    int size = qrcodegen_getSize(qr) + 8;
    for (int y = 0; y < 128; y++)
        for (int x = 0; x < 128; x++)
            if (qrcodegen_getModule(qr, x * size / 128 - 4, y * size / 128 - 4))
                pixels[y * 17 + 1 + x / 8] |= (uint8_t)(0x80 >> (x % 8));
    uLongf len = sizeof compressed;
    if (compress2(compressed, &len, pixels, sizeof pixels, Z_BEST_COMPRESSION) != Z_OK)
        return;
    const uint8_t signature[] = {137, 80, 78, 71, 13, 10, 26, 10};
    memcpy(png, signature, sizeof signature);
    const uint8_t header[] = {0, 0, 0, 128, 0, 0, 0, 128, 1, 3, 0, 0, 0};
    const uint8_t palette[] = {255, 255, 255, 0, 0, 0};
    size_t n = 8;
    n += chunk(png + n, "IHDR", header, sizeof header);
    n += chunk(png + n, "PLTE", palette, sizeof palette);
    n += chunk(png + n, "IDAT", compressed, (size_t)len);
    n += chunk(png + n, "IEND", NULL, 0);
    char data_url[sizeof png * 4 / 3 + 32];
    const char prefix[] = "data:image/png;base64,";
    memcpy(data_url, prefix, sizeof prefix - 1);
    base64_encode(data_url + sizeof prefix - 1, png, n);
    json_key_str(w, "QR", data_url);
}

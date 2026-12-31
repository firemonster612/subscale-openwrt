/* Render login QR matrices in the pinned reference's terminal formats. */
#include "cli/cli_qr.h"
#include "../../third_party/qrcodegen/qrcodegen.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_qr_internal.h"
#include <errno.h>
#include <linux/kd.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int utf8_locale(void)
{
    const char *all = getenv("LC_ALL"), *ctype = getenv("LC_CTYPE"), *lang = getenv("LANG");
    if (all && *all)
        ctype = lang = all;
    const char *values[] = {ctype, lang};
    for (unsigned i = 0; i < 2; i++) {
        size_t n = values[i] ? strlen(values[i]) : 0;
        if (n >= 6 && !strcmp(values[i] + n - 6, ".UTF-8"))
            return 1;
    }
    return 0;
}

static const char *auto_format(void)
{
    if (!utf8_locale())
        return "ascii";
    if (!isatty(2))
        return "small";
    int mode;
    if (ioctl(2, KDGKBMODE, &mode))
        return errno == ENOTTY ? "small" : NULL;
    if (mode != K_UNICODE)
        return "ascii";
    /* GIO_UNIMAP uses a 16-bit entry count, so the kernel bounds this storage. */
    static struct unipair cli_qr_unimap[UINT16_MAX];
    struct unimapdesc map = {0};
    if (ioctl(2, GIO_UNIMAP, &map) && errno != ENOMEM)
        return NULL;
    if (!map.entry_ct)
        return "small";
    map.entries = cli_qr_unimap;
    if (ioctl(2, GIO_UNIMAP, &map))
        return NULL;
    int full = 0;
    for (unsigned i = 0; i < map.entry_ct; i++) {
        if (map.entries[i].unicode == 0x2584)
            return "small";
        if (map.entries[i].unicode == 0x2588)
            full = 1;
    }
    return full ? "large" : "small";
}

void cli_qr_print(const char *url, const char *format)
{
    if (!format)
        return;
    const uint8_t *qr = cli_qr_matrix(url);
    if (!qr)
        return;
    if (!strcmp(format, "auto"))
        format = auto_format();
    if (!format)
        return;
    int small = !strcmp(format, "small"), ascii = !strcmp(format, "ascii");
    if (!small && !ascii && strcmp(format, "large") != 0) {
        fd_printf(2, "unknown QR code format: \"%s\"\n", format);
        return;
    }
    int size = qrcodegen_getSize(qr) + 8;
    for (int y = 0; y < size; y += small ? 2 : 1) {
        char row[(4 * CLI_QR_VERSION + 25) * 6 + 1];
        size_t n = 0;
        for (int x = 0; x < size; x++) {
            int top = qrcodegen_getModule(qr, x - 4, y - 4);
            int bottom = qrcodegen_getModule(qr, x - 4, y - 3);
            const char *cell;
            if (!small && top)
                cell = "  ";
            else if (!small)
                cell = ascii ? "##" : "██";
            else if (y == size - 1)
                cell = top ? " " : "▀";
            else if (top)
                cell = bottom ? " " : "▄";
            else
                cell = bottom ? "▀" : "█";
            size_t len = strlen(cell);
            memcpy(row + n, cell, len + 1);
            n += len;
        }
        row[n++] = '\n';
        if (write_all(2, row, n))
            return;
    }
    (void)write_all(2, LIT("\n"));
}

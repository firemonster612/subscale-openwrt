/* net/http.DetectContentType: the mimesniff signatures in Go's order.
 * Copyright 2011 The Go Authors. All rights reserved. SPDX-License-Identifier: BSD-3-Clause */
#include "proto/sniff.h"
#include "base/ascii.h"
#include "base/lit.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Media types, indexed by struct sig.type. */
enum {
    T_XML,
    T_PDF,
    T_PS,
    T_UTF16BE,
    T_UTF16LE,
    T_UTF8,
    T_ICON,
    T_BMP,
    T_GIF,
    T_WEBP,
    T_PNG,
    T_JPEG,
    T_AIFF,
    T_MPEG,
    T_OGG,
    T_MIDI,
    T_AVI,
    T_WAVE,
    T_MP4,
    T_WEBM,
    T_EOT,
    T_TTF,
    T_OTF,
    T_TTC,
    T_WOFF,
    T_WOFF2,
    T_GZIP,
    T_ZIP,
    T_RAR,
    T_WASM
};
static const char *const types[] = {"text/xml; charset=utf-8",
                                    "application/pdf",
                                    "application/postscript",
                                    "text/plain; charset=utf-16be",
                                    "text/plain; charset=utf-16le",
                                    "text/plain; charset=utf-8",
                                    "image/x-icon",
                                    "image/bmp",
                                    "image/gif",
                                    "image/webp",
                                    "image/png",
                                    "image/jpeg",
                                    "audio/aiff",
                                    "audio/mpeg",
                                    "application/ogg",
                                    "audio/midi",
                                    "video/avi",
                                    "audio/wave",
                                    "video/mp4",
                                    "video/webm",
                                    "application/vnd.ms-fontobject",
                                    "font/ttf",
                                    "font/otf",
                                    "font/collection",
                                    "font/woff",
                                    "font/woff2",
                                    "application/x-gzip",
                                    "application/zip",
                                    "application/x-rar-compressed",
                                    "application/wasm"};
/* mask: 0 for a prefix, else masks[mask - 1] ANDs the data first. */
static const char *const masks[] = {"\xFF\xFF\0\0", "\xFF\xFF\xFF\0",
                                    "\xFF\xFF\xFF\xFF\0\0\0\0\xFF\xFF\xFF\xFF\xFF\xFF"};
enum {
    M16 = 1,
    M24,
    RIFF /* its first 12 bytes serve the 12-byte RIFF patterns */
};
struct sig {
    const char *pat;
    uint8_t len, mask, type;
};
#define S(pat, mask, type) {(pat), sizeof(pat) - 1, (mask), (type)}
/* After the HTML tags and "<?xml"; Go's mp4Sig and the font-object check run in place. */
static const struct sig sigs[] = {
    S("%PDF-", 0, T_PDF),
    S("%!PS-Adobe-", 0, T_PS),
    S("\xFE\xFF\0\0", M16, T_UTF16BE),
    S("\xFF\xFE\0\0", M16, T_UTF16LE),
    S("\xEF\xBB\xBF\0", M24, T_UTF8),
    S("\0\0\1\0", 0, T_ICON),
    S("\0\0\2\0", 0, T_ICON),
    S("BM", 0, T_BMP),
    S("GIF87a", 0, T_GIF),
    S("GIF89a", 0, T_GIF),
    S("RIFF\0\0\0\0WEBPVP", RIFF, T_WEBP),
    S("\x89PNG\r\n\x1A\n", 0, T_PNG),
    S("\xFF\xD8\xFF", 0, T_JPEG),
    S("FORM\0\0\0\0AIFF", RIFF, T_AIFF),
    S("ID3", 0, T_MPEG),
    S("OggS\0", 0, T_OGG),
    S("MThd\0\0\0\6", 0, T_MIDI),
    S("RIFF\0\0\0\0AVI ", RIFF, T_AVI),
    S("RIFF\0\0\0\0WAVE", RIFF, T_WAVE),
    {NULL, 0, 0, T_MP4},
    S("\x1A\x45\xDF\xA3", 0, T_WEBM),
    {NULL, 0, 0, T_EOT},
    S("\0\1\0\0", 0, T_TTF),
    S("OTTO", 0, T_OTF),
    S("ttcf", 0, T_TTC),
    S("wOFF", 0, T_WOFF),
    S("wOF2", 0, T_WOFF2),
    S("\x1F\x8B\x08", 0, T_GZIP),
    S("PK\3\4", 0, T_ZIP),
    S("Rar!\x1A\7\0", 0, T_RAR),
    S("Rar!\x1A\7\1\0", 0, T_RAR),
    S("\0asm", 0, T_WASM),
};
/* Go's htmlSig list: a case-insensitive tag, then ' ' or '>'. */
static const char *const html[] = {"<!DOCTYPE HTML",
                                   "<HTML",
                                   "<HEAD",
                                   "<SCRIPT",
                                   "<IFRAME",
                                   "<H1",
                                   "<DIV",
                                   "<FONT",
                                   "<TABLE",
                                   "<A",
                                   "<STYLE",
                                   "<TITLE",
                                   "<B",
                                   "<BODY",
                                   "<BR",
                                   "<P",
                                   "<!--"};

static int is_html(const uint8_t *d, size_t n)
{
    for (size_t k = 0; k < sizeof html / sizeof *html; k++) {
        const char *h = html[k];
        size_t len = strlen(h), i = 0;
        while (i < len && i < n &&
               (uint8_t)h[i] == (ascii_is_upper((unsigned char)h[i]) ? d[i] & 0xDF : d[i]))
            i++;
        if (i == len && n > len && (d[len] == ' ' || d[len] == '>'))
            return 1;
    }
    return 0;
}
static int mp4(const uint8_t *d, size_t n)
{
    if (n < 12)
        return 0;
    size_t box = (size_t)d[0] << 24 | (size_t)d[1] << 16 | (size_t)d[2] << 8 | d[3];
    if (n < box || box % 4 || memcmp(d + 4, LIT("ftyp")) != 0)
        return 0;
    for (size_t st = 8; st < box; st += 4)
        if (st != 12 && !memcmp(d + st, LIT("mp4")))
            return 1;
    return 0;
}
static int match(const struct sig *s, const uint8_t *d, size_t n)
{
    if (!s->pat)
        return s->type == T_MP4 ? mp4(d, n) : n >= 36 && d[34] == 'L' && d[35] == 'P';
    if (n < s->len)
        return 0;
    for (size_t i = 0; i < s->len; i++)
        if ((s->mask ? d[i] & (uint8_t)masks[s->mask - 1][i] : d[i]) != (uint8_t)s->pat[i])
            return 0;
    return 1;
}
const char *sniff_content_type(const uint8_t *data, size_t n)
{
    if (n > SNIFF_LEN)
        n = SNIFF_LEN;
    size_t ws = 0;
    while (ws < n && strchr("\t\n\f\r ", data[ws]) && data[ws])
        ws++;
    if (is_html(data + ws, n - ws))
        return "text/html; charset=utf-8";
    if (n - ws >= 5 && !memcmp(data + ws, LIT("<?xml")))
        return types[T_XML];
    for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++)
        if (match(&sigs[i], data, n))
            return types[sigs[i].type];
    for (size_t i = ws; i < n; i++) {
        uint8_t b = data[i];
        if (b <= 0x08 || b == 0x0B || (b >= 0x0E && b <= 0x1A) || (b >= 0x1C && b <= 0x1F))
            return "application/octet-stream";
    }
    return types[T_UTF8];
}

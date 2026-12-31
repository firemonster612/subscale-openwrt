/* Check the signatures in Go net/http's DetectContentType order. */
#include "../support/check.h"
#include "proto/sniff.h"
#include <string.h>

#define SAMPLE(bytes, type) {bytes, sizeof(bytes) - 1, type}
#define HTML(tag) SAMPLE(tag, "text/html; charset=utf-8")
#define FONT_OBJECT "application/vnd.ms-fontobject"
static const struct {
    const char *bytes;
    size_t len;
    const char *type;
} signatures[] = {
    HTML("<!DOCTYPE HTML>"),
    HTML("<html>"),
    HTML("<HEAD>"),
    HTML("<SCRIPT>"),
    HTML("<IFRAME>"),
    HTML("<H1>"),
    HTML("<DIV>"),
    HTML("<FONT>"),
    HTML("<TABLE>"),
    HTML("<A>"),
    HTML("<STYLE>"),
    HTML("<TITLE>"),
    HTML("<B>"),
    HTML("<BODY>"),
    HTML("<BR>"),
    HTML("<P>"),
    HTML("<!-- text"),
    SAMPLE(" \t<?xml", "text/xml; charset=utf-8"),
    SAMPLE("%PDF-", "application/pdf"),
    SAMPLE("%!PS-Adobe-", "application/postscript"),
    SAMPLE("\xFE\xFF..", "text/plain; charset=utf-16be"),
    SAMPLE("\xFF\xFE..", "text/plain; charset=utf-16le"),
    SAMPLE("\xEF\xBB\xBF.", "text/plain; charset=utf-8"),
    SAMPLE("\0\0\1\0", "image/x-icon"),
    SAMPLE("\0\0\2\0", "image/x-icon"),
    SAMPLE("BM", "image/bmp"),
    SAMPLE("GIF87a", "image/gif"),
    SAMPLE("GIF89a", "image/gif"),
    SAMPLE("RIFF....WEBPVP", "image/webp"),
    SAMPLE("\x89PNG\r\n\x1A\n", "image/png"),
    SAMPLE("\xFF\xD8\xFF", "image/jpeg"),
    SAMPLE("FORM....AIFF", "audio/aiff"),
    SAMPLE("ID3", "audio/mpeg"),
    SAMPLE("OggS\0", "application/ogg"),
    SAMPLE("MThd\0\0\0\6", "audio/midi"),
    SAMPLE("RIFF....AVI ", "video/avi"),
    SAMPLE("RIFF....WAVE", "audio/wave"),
    SAMPLE("\0\0\0\x0C"
           "ftypmp42",
           "video/mp4"),
    SAMPLE("\x1A\x45\xDF\xA3", "video/webm"),
    SAMPLE("..................................LP", FONT_OBJECT),
    SAMPLE("\0\1\0\0", "font/ttf"),
    SAMPLE("OTTO", "font/otf"),
    SAMPLE("ttcf", "font/collection"),
    SAMPLE("wOFF", "font/woff"),
    SAMPLE("wOF2", "font/woff2"),
    SAMPLE("\x1F\x8B\x08", "application/x-gzip"),
    SAMPLE("PK\3\4", "application/zip"),
    SAMPLE("Rar!\x1A\7\0", "application/x-rar-compressed"),
    SAMPLE("Rar!\x1A\7\1\0", "application/x-rar-compressed"),
    SAMPLE("\0asm", "application/wasm"),
    SAMPLE("plain text", "text/plain; charset=utf-8"),
    SAMPLE("\0", "application/octet-stream"),
};
int main(void)
{
    int font_precedes = 0;
    for (size_t i = 0; i < sizeof signatures / sizeof *signatures; i++) {
        uint8_t data[36] = {0};
        CHECK(signatures[i].len <= sizeof data);
        memcpy(data, signatures[i].bytes, signatures[i].len);
        const char *type = signatures[i].type;
        CHECK_STR(sniff_content_type(data, signatures[i].len), type);
        font_precedes |= !strcmp(type, FONT_OBJECT);
        /* This masked signature can overlap every entry in the table. */
        data[34] = 'L';
        data[35] = 'P';
        CHECK_STR(sniff_content_type(data, sizeof data), font_precedes ? FONT_OBJECT : type);
    }
    return 0;
}

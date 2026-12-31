/* Go base64 encodings: standard or URL-safe, padded or raw. */
#include "base/base64.h"
#include "base/ascii.h"
#include <stddef.h>
#include <stdint.h>

void base64_encode(char *dst, const uint8_t *src, size_t n)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)src[i] << 16;
        if (i + 1 < n)
            v |= (uint32_t)src[i + 1] << 8;
        if (i + 2 < n)
            v |= src[i + 2];
        *dst++ = alphabet[v >> 18];
        *dst++ = alphabet[(v >> 12) & 63];
        *dst++ = alphabet[i + 1 < n ? (v >> 6) & 63 : 64];
        *dst++ = alphabet[i + 2 < n ? v & 63 : 64];
    }
    *dst = 0;
}

size_t base64_encode_as(char *dst, const uint8_t *src, size_t n, enum base64_encoding encoding)
{
    base64_encode(dst, src, n);
    size_t len = 4 * ((n + 2) / 3);
    if (encoding & BASE64_RAW_STD)
        while (len && dst[len - 1] == '=')
            dst[--len] = 0;
    for (size_t i = 0; (encoding & BASE64_URL) && i < len; i++) {
        if (dst[i] == '+')
            dst[i] = '-';
        else if (dst[i] == '/')
            dst[i] = '_';
    }
    return len;
}

static int value(int c, enum base64_encoding encoding)
{
    if (ascii_is_upper(c))
        return c - 'A';
    if (ascii_is_lower(c))
        return c - 'a' + 26;
    if (ascii_is_digit(c))
        return c - '0' + 52;
    if (c == (encoding & BASE64_URL ? '-' : '+'))
        return 62;
    if (c == (encoding & BASE64_URL ? '_' : '/'))
        return 63;
    return -1;
}
void base64_stream_init(struct base64_stream *s, uint8_t *out, size_t cap)
{
    *s = (struct base64_stream){.out = out, .cap = cap};
}
static void feed(struct base64_stream *s, const char *text, size_t n, enum base64_encoding encoding)
{
    for (size_t i = 0; i < n && !s->bad; i++) {
        if (text[i] == '\n' || text[i] == '\r')
            continue;
        if (text[i] == '=') {
            s->bad = (encoding & BASE64_RAW_STD) || ++s->padding > 2;
            continue;
        }
        int v = value((unsigned char)text[i], encoding);
        if (v < 0 || s->padding) {
            s->bad = 1;
            return;
        }
        s->acc = s->acc << 6 | (uint32_t)v;
        s->bits += 6;
        if (s->bits < 8)
            continue;
        s->bits -= 8;
        if (s->len == s->cap) {
            s->bad = 1;
            return;
        }
        s->out[s->len++] = (uint8_t)(s->acc >> s->bits);
        s->acc &= (UINT32_C(1) << s->bits) - 1;
    }
}
void base64_stream_feed(struct base64_stream *s, const char *text, size_t n)
{
    feed(s, text, n, BASE64_STD);
}

int base64_stream_finish(const struct base64_stream *s)
{
    /* The bits left after the last byte are those the padding stands for: none, or the
     * 2 or 4 of a group of 3 or 2 characters. */
    unsigned leftover;
    if (s->padding == 1)
        leftover = 2;
    else if (s->padding == 2)
        leftover = 4;
    else
        leftover = 0;
    return !s->bad && s->bits == leftover ? 0 : -1;
}
int base64_decode_as(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len,
                     enum base64_encoding encoding)
{
    struct base64_stream s;
    base64_stream_init(&s, dst, cap);
    feed(&s, src, n, encoding);
    if ((encoding & BASE64_RAW_STD) ? s.bad || s.bits == 6 : base64_stream_finish(&s))
        return -1;
    *len = s.len;
    return 0;
}

int base64_decode(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len)
{
    return base64_decode_as(dst, cap, src, n, len, BASE64_STD);
}

/* Go's base64.StdEncoding. */
#ifndef SUBSCALE_BASE64_H
#define SUBSCALE_BASE64_H
#include <stddef.h>
#include <stdint.h>

enum base64_encoding {
    BASE64_STD,
    BASE64_URL,
    BASE64_RAW_STD,
    BASE64_RAW_URL
};

/* The same destination capacity suffices for all alphabets and padding modes. */
size_t base64_encode_as(char *dst, const uint8_t *src, size_t n, enum base64_encoding encoding);
int base64_decode_as(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len,
                     enum base64_encoding encoding);

/* Standard alphabet with '=' padding, as Go's base64.StdEncoding.
 * dst needs 4*((n+2)/3)+1 bytes; it is NUL-terminated. */
void base64_encode(char *dst, const uint8_t *src, size_t n);
/* Strict padded decoding into at most cap bytes; *len gets the decoded size.
 * CR and LF are ignored. Returns -1 on bad characters, bad padding or overflow. */
int base64_decode(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len);
/* The same decoding a piece at a time, for text that arrives in pieces: init, feed each
 * piece, then finish, which returns 0 when the whole text decoded as base64_decode would
 * take it, or -1. len counts the bytes decoded into out. */
struct base64_stream {
    uint8_t *out;
    size_t cap, len;
    uint32_t acc;           /* bits decoded but not yet a byte */
    unsigned bits, padding; /* how many bits acc holds; '=' characters seen */
    int bad;
};
void base64_stream_init(struct base64_stream *s, uint8_t *out, size_t cap);
void base64_stream_feed(struct base64_stream *s, const char *text, size_t n);
int base64_stream_finish(const struct base64_stream *s);
#endif

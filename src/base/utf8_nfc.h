/* Stream-safe NFC normalization of UTF-8 strings, matching x/text norm.NFC.String. */
#ifndef SUBSCALE_UTF8_NFC_H
#define SUBSCALE_UTF8_NFC_H
#include <stddef.h>
#include <stdint.h>

/* Writes up to cap bytes without a terminator. Returns SIZE_MAX if they do not fit. */
size_t utf8_nfc(uint8_t *out, size_t cap, const uint8_t *input, size_t len);

#endif

/* Go's base32.StdEncoding without padding. */
#ifndef SUBSCALE_BASE32_H
#define SUBSCALE_BASE32_H
#include <stddef.h>
#include <stdint.h>

/* Standard alphabet without padding, as Go's base32.StdEncoding.WithPadding(NoPadding).
 * dst needs (8*n+4)/5+1 bytes; it is NUL-terminated. Decode skips CR and LF and rejects incomplete quanta. */
void base32_encode(char *dst, const uint8_t *src, size_t n);
int base32_decode(uint8_t *dst, size_t cap, const char *src, size_t n, size_t *len);
#endif

/* Hexadecimal text of byte strings. */
#ifndef SUBSCALE_HEX_H
#define SUBSCALE_HEX_H
#include <stddef.h>
#include <stdint.h>

/* The sixteen digits, indexed by value: hex_lower[10] is 'a', hex_upper[10] is 'A'. */
extern const char hex_lower[], hex_upper[];
/* dst needs 2*n+1 bytes. Decode takes the number of hex characters, even only. */
void hex_encode(char *dst, const uint8_t *src, size_t n);
/* The same in upper case, as Go's %X of a []byte. */
void hex_encode_upper(char *dst, const uint8_t *src, size_t n);
int hex_decode(uint8_t *dst, const char *src, size_t n);
/* Value of one hexadecimal digit of either case, or -1. */
int hex_digit(int c);
#endif

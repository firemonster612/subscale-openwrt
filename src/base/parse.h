/* Bounded parsing of unsigned numbers and key text, the inverse of fmt's writers. */
#ifndef SUBSCALE_PARSE_H
#define SUBSCALE_PARSE_H
#include <stddef.h>
#include <stdint.h>

/* All n characters must be digits of base (10 or 16); n == 0 and overflow
 * fail. Signs, spaces and prefixes are the caller's job. Returns 0 or -1. */
int parse_u64(const char *s, size_t n, unsigned base, uint64_t *v);
/* The text fmt_key writes for prefix back into out; 0, or -1 for any other text. */
int parse_key_text(uint8_t out[32], const char *prefix, const char *text);
#endif

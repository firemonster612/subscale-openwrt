/* ASCII byte classes, case mapping and space trimming, as Go's strings and unicode packages
 * treat bytes below 0x80. No locale: bytes from 0x80 up are in no class and map to
 * themselves. */
#ifndef SUBSCALE_ASCII_H
#define SUBSCALE_ASCII_H
#include <stddef.h>

static inline int ascii_is_upper(unsigned c)
{
    return c >= 'A' && c <= 'Z';
}
static inline int ascii_is_lower(unsigned c)
{
    return c >= 'a' && c <= 'z';
}
static inline int ascii_is_alpha(unsigned c)
{
    return ascii_is_upper(c) || ascii_is_lower(c);
}
static inline int ascii_is_digit(unsigned c)
{
    return c >= '0' && c <= '9';
}
static inline int ascii_is_alnum(unsigned c)
{
    return ascii_is_alpha(c) || ascii_is_digit(c);
}
/* unicode.IsSpace below 0x80: space, \t, \n, \v, \f and \r. */
static inline int ascii_is_space(unsigned c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}
/* JSON's whitespace (RFC 8259), which XML and HuJSON share: space, \t, \n and \r. */
static inline int ascii_is_json_space(unsigned c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
/* Space or tab: the optional whitespace (OWS) Go's net/textproto trims around a header
 * value. */
static inline int ascii_is_blank(unsigned c)
{
    return c == ' ' || c == '\t';
}
static inline char ascii_to_lower(char c)
{
    return (char)(ascii_is_upper(c) ? c - 'A' + 'a' : c);
}
static inline char ascii_to_upper(char c)
{
    return (char)(ascii_is_lower(c) ? c - 'a' + 'A' : c);
}
static inline void ascii_lower_in_place(char *s)
{
    for (; *s; s++)
        *s = ascii_to_lower(*s);
}
/* strings.TrimSpace over ASCII space: moves *s past the leading space of s[0..n) and returns
 * the length left without the trailing space. */
static inline size_t ascii_trim_space(const char **s, size_t n)
{
    while (n && ascii_is_space(**s)) {
        ++*s;
        n--;
    }
    while (n && ascii_is_space((*s)[n - 1]))
        n--;
    return n;
}
#endif

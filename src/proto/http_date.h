/* HTTP dates (RFC 9110 section 5.6.7) without locale or libc time parsing. */
#ifndef SUBSCALE_HTTP_DATE_H
#define SUBSCALE_HTTP_DATE_H
#include <stddef.h>
#include <stdint.h>
/* IMF-fixdate in UTC; 30 bytes including the terminator. Returns 0 or -1. */
int http_date_format(char out[30], int64_t unix_sec);
/* Go's http.ParseTime: IMF-fixdate, RFC 850 or asctime, always UTC. The n bytes
 * at s need no terminator. Stores Unix seconds and returns 0, or returns -1. */
int http_date_parse(const char *s, size_t n, int64_t *out);
#endif

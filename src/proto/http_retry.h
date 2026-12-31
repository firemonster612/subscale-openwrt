/* HTTP Retry-After decoding without locale or blocking time APIs. */
#ifndef SUBSCALE_HTTP_RETRY_H
#define SUBSCALE_HTTP_RETRY_H
#include <stddef.h>
#include <stdint.h>
/* Milliseconds to wait for delta seconds or an IMF-fixdate, else zero.
 * now_ms is Unix milliseconds. The caller applies its own retry policy. */
uint64_t http_retry_after(const char *s, size_t n, int64_t now_ms);
#endif

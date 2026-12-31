/* Go's time.ParseDuration. */
#ifndef SUBSCALE_FLAG_DURATION_H
#define SUBSCALE_FLAG_DURATION_H
#include <stddef.h>
#include <stdint.h>

/* time.ParseDuration's grammar ("1.5s", "1m30s", "-2h"); returns 0 or -1. */
int flag_duration_parse(const char *s, int64_t *ns);
/* As above, with time.ParseDuration's error written to out on failure. */
int flag_duration_parse_error(const char *s, int64_t *ns, char *out, size_t cap);
#endif

/* Read cprobe request fields and write replies for harness/oracle/fuzz.go. */
#ifndef SUBSCALE_TEST_PROBE_IO_H
#define SUBSCALE_TEST_PROBE_IO_H
#include <stddef.h>
#include <stdint.h>

struct probe_req;

/* Hex-decoded field, or NULL if absent. *len gets its length. */
const uint8_t *probe_field(const struct probe_req *r, const char *name, size_t *len);
/* A present field of exactly want bytes, or NULL. */
const uint8_t *probe_fixed(const struct probe_req *r, const char *name, size_t want);
/* Copy a present field as a C string. NULL if it contains NUL or does not fit. */
const char *probe_text(const struct probe_req *r, const char *name, char *out, size_t cap);

/* Reply with exactly one of these per request. */
void probe_hex(const uint8_t *p, size_t n);
void probe_err(const char *msg);
#endif

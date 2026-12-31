/* strconv's integer parsing with Go flag error text. */
#ifndef SUBSCALE_FLAG_INTEGER_H
#define SUBSCALE_FLAG_INTEGER_H
#include <stdint.h>

/* strconv base-0 integer flags: NULL on success, otherwise Go flag error text. */
const char *flag_integer_parse_i64(const char *s, int64_t *out);
const char *flag_integer_parse_u64(const char *s, uint64_t *out);
/* strconv.Atoi: NULL with *out set, or the reason it fails ("invalid syntax" or "value out
 * of range"). */
const char *flag_integer_atoi(const char *s, int64_t *out);
#endif

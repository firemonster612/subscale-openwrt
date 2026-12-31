/* Borrowed values read from already validated JSON text, without a DOM. */
#ifndef SUBSCALE_JSON_VALUE_H
#define SUBSCALE_JSON_VALUE_H
#include <stddef.h>

/* JSON kind names for diagnostics, and one RFC 6901 pointer segment appended in place. */
const char *json_value_kind(const char *value);
size_t json_value_pointer_append(char *out, size_t used, size_t cap, const char *key);
#include <stdint.h>

/* Walk an already validated JSON object or array without allocating a DOM.
 * cursor starts at 0; returns the next value's slice, or NULL at the end.
 * Object keys are decoded into key when provided; an undersized key fails.
 * json_value_member finds one object member, skipping keys over 511 bytes. Slices borrow
 * the original text. */
const char *json_value_next(const char *s, size_t n, size_t *cursor, char *key, size_t cap,
                            size_t *len);
/* json_value_next without the key: the next array element or member value. */
const char *json_value_item(const char *s, size_t n, size_t *cursor, size_t *len);
const char *json_value_member(const char *s, size_t n, const char *key, size_t *len);
/* Where the value or key starting at s[i] ends: past its closing quote or bracket, or at the
 * first delimiter outside it. */
size_t json_value_end(const char *s, size_t n, size_t i);
/* Object members in byte order of their decoded keys, as Go encodes a map: the value of the
 * first key after `after` (NULL: from the start), with that key decoded into out. NULL at the
 * end, or when a key is longer than JSON_KEY_MAX - 1 bytes or does not fit cap. after may be
 * out. */
const char *json_value_next_key(const char *obj, size_t n, const char *after, char *out, size_t cap,
                                size_t *len);
/* Decode one JSON string; -1 for another type or insufficient space, leaving out "". The _n
 * form gives its length, as it may hold NUL bytes. */
int json_value_string(const char *s, size_t n, char *out, size_t cap);
int json_value_string_n(const char *s, size_t n, char *out, size_t cap, size_t *len);
/* Whether a value is null. */
int json_value_is_null(const char *s, size_t n);
/* A []byte as encoding/json writes it, a string of standard base64 that is never escaped,
 * decoded into dst; 0, or -1 for anything else or more than cap bytes. */
int json_value_base64(const char *s, size_t n, uint8_t *dst, size_t cap, size_t *len);
/* Whether s holds one valid JSON value that is an object or null, as json.Decoder decodes
 * into a struct. */
int json_value_object_or_null(const char *s, size_t n);
/* A nonnegative number without exponent, at most 1000000, in millionths with further digits
 * truncated; 0, or -1 for anything else. */
int json_value_micros(const char *s, size_t n, uint64_t *out);
#endif

/* Compact Go-compatible JSON output into a fixed buffer or a callback, and windows over it. */
#ifndef SUBSCALE_JSON_WRITE_H
#define SUBSCALE_JSON_WRITE_H
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>

struct json_w {
    char *buf;
    size_t len, cap;
    int overflow;
    uint8_t stack[JSON_MAX_DEPTH + 1], depth;
    void (*write)(void *ctx, const char *s, size_t n);
    void *ctx;
};
/* Output is length-delimited, without a terminator. Overflow is sticky and
 * stops output. Balanced calls support at most 64 nested objects/arrays. */
void json_w_init(struct json_w *w, char *buf, size_t cap);
/* Replay an existing writer into a bounded window of its output. Indentation
 * follows encoding/json; offset counts output bytes, including indentation. */
struct json_window {
    char *buf;
    const char *indent;
    size_t cap, offset, total, len;
    unsigned depth;
    uint8_t previous, quoted, escaped;
    void (*write)(void *ctx, const char *s, size_t n);
    void *ctx;
};
void json_w_window(struct json_w *w, struct json_window *output);
/* How json_window_end finishes: as it is, or with json.Encoder's newline. */
enum json_window_ending {
    JSON_WINDOW_BARE,
    JSON_WINDOW_NEWLINE
};
void json_window_end(struct json_window *output, enum json_window_ending ending);
/* Where a writer json_w_window set up stands between two runs: its nesting and its window's
 * indentation state, so a later run can go on from there with a fresh window. */
struct json_resume {
    uint8_t stack[JSON_MAX_DEPTH + 1], depth;
    uint8_t window_depth, previous, quoted, escaped;
};
void json_w_save(const struct json_w *w, struct json_resume *at);
/* json_w_window, then w and output go on from at. */
void json_w_resume(struct json_w *w, struct json_window *output, const struct json_resume *at);
void json_obj(struct json_w *w);
void json_obj_end(struct json_w *w);
void json_arr(struct json_w *w);
void json_arr_end(struct json_w *w);
void json_key(struct json_w *w, const char *s);
void json_str(struct json_w *w, const char *s, size_t n);
struct json_span {
    const char *value;
    size_t len;
};
/* Join already escaped JSON string contents, without their enclosing quotes. */
void json_str_join(struct json_w *w, const struct json_span *parts, size_t count);
/* JSON string escaping without Go v1's HTML/JavaScript escapes, as json/v2. */
void json_str_plain(struct json_w *w, const char *s, size_t n);
/* A []byte as encoding/json writes it: padded base64 in base64.StdEncoding's alphabet, or
 * URLEncoding's. Writing nil as null is the caller's job. */
enum json_base64_alphabet {
    JSON_BASE64_STD,
    JSON_BASE64_URL
};
void json_base64(struct json_w *w, const uint8_t *p, size_t n, enum json_base64_alphabet alphabet);
/* A key and its NUL-terminated string value. */
void json_key_str(struct json_w *w, const char *key, const char *s);
/* json_key followed by the value. */
void json_key_bool(struct json_w *w, const char *key, int b);
void json_key_i64(struct json_w *w, const char *key, int64_t n);
void json_key_u64(struct json_w *w, const char *key, uint64_t n);
/* A duration of us microseconds as encoding/json writes time.Duration.Seconds(): the
 * float64's shortest digits, which at these magnitudes have no exponent ("0", "0.0015"). */
void json_key_seconds(struct json_w *w, const char *key, uint64_t us);
void json_i64(struct json_w *w, int64_t n);
void json_u64(struct json_w *w, uint64_t n);
void json_bool(struct json_w *w, int b);
void json_null(struct json_w *w);
/* Insert one already validated JSON value verbatim. */
void json_raw(struct json_w *w, const char *s, size_t n);
/* Write one token as json_parser hands it to its callback, re-encoding strings. A key
 * of JSON_KEY_MAX bytes or more, or one holding a NUL, sets overflow. */
void json_w_token(struct json_w *w, enum json_tok t, const char *s, size_t n);
/* Re-indent one valid JSON text as Go's json.Indent does with no prefix:
 * existing insignificant whitespace is dropped and empty {} and [] stay on
 * one line. Returns the output length, or (size_t)-1 if it exceeds cap or src closes a
 * bracket it never opened. */
size_t json_indent(char *dst, size_t cap, const char *src, size_t n, const char *indent);
#endif

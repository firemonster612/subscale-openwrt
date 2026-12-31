/* Fixed-buffer JSON writer with Go encoding/json string escaping. */
#include "proto/json_write.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/utf8.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>

static void append(struct json_w *w, const char *s, size_t n)
{
    if (w->overflow)
        return;
    if (w->write) {
        w->write(w->ctx, s, n);
        w->len += n;
        return;
    }
    if (n > w->cap - w->len) {
        w->overflow = 1;
        return;
    }
    if (n)
        memcpy(w->buf + w->len, s, n);
    w->len += n;
}

/* Writer stack: empty array/root, populated array/root, object key positions,
 * and object value position. Public calls supply balanced structure. */
enum {
    W_EMPTY,
    W_COMMA,
    W_KEY,
    W_KEY_COMMA,
    W_VALUE
};
enum string_escaping {
    STRING_HTML,
    STRING_JSON
};
static void before(struct json_w *w)
{
    uint8_t *s = &w->stack[w->depth];
    if (*s == W_COMMA)
        append(w, ",", 1);
    if (*s == W_VALUE)
        *s = W_KEY_COMMA;
    else
        *s = W_COMMA;
}

/* Kept out of line: inlined, the zeroing expands into stores at every caller. */
__attribute__((noinline)) void json_w_init(struct json_w *w, char *buf, size_t cap)
{
    memset(w, 0, sizeof *w);
    w->buf = buf;
    w->cap = cap;
}

static void container(struct json_w *w, int object)
{
    if (w->overflow)
        return;
    if (w->depth == JSON_MAX_DEPTH) {
        w->overflow = 1;
        return;
    }
    before(w);
    append(w, object ? "{" : "[", 1);
    w->stack[++w->depth] = object ? W_KEY : W_EMPTY;
}

void json_obj(struct json_w *w)
{
    container(w, 1);
}
void json_arr(struct json_w *w)
{
    container(w, 0);
}
void json_obj_end(struct json_w *w)
{
    if (!w->overflow) {
        append(w, "}", 1);
        if (w->depth)
            w->depth--;
    }
}
void json_arr_end(struct json_w *w)
{
    if (!w->overflow) {
        append(w, "]", 1);
        if (w->depth)
            w->depth--;
    }
}

static void quote(struct json_w *w, const char *s, size_t n, enum string_escaping escaping)
{
    append(w, "\"", 1);
    for (size_t i = 0; i < n && !w->overflow;) {
        uint32_t c;
        unsigned k = utf8_decode((const uint8_t *)s + i, n - i, &c);
        if (!utf8_valid(k, c)) {
            append(w, "\xef\xbf\xbd", 3);
            i++;
            continue;
        }
        const char *escape = NULL;
        switch (c) {
        case '\b':
            escape = "\\b";
            break;
        case '\f':
            escape = "\\f";
            break;
        case '\n':
            escape = "\\n";
            break;
        case '\r':
            escape = "\\r";
            break;
        case '\t':
            escape = "\\t";
            break;
        case '"':
            escape = "\\\"";
            break;
        case '\\':
            escape = "\\\\";
            break;
        default:
            break;
        }
        if (escape)
            append(w, escape, 2);
        else if (c < 32 ||
                 (escaping == STRING_HTML &&
                  (c == '<' || c == '>' || c == '&' || c == 0x2028 || c == 0x2029))) {
            char b[] = {'\\',
                        'u',
                        hex_lower[(c >> 12) & 15],
                        hex_lower[(c >> 8) & 15],
                        hex_lower[(c >> 4) & 15],
                        hex_lower[c & 15]};
            append(w, b, sizeof b);
        } else
            append(w, s + i, k);
        i += k;
    }
    append(w, "\"", 1);
}

void json_key(struct json_w *w, const char *s)
{
    if (w->overflow)
        return;
    if (w->stack[w->depth] == W_KEY_COMMA)
        append(w, ",", 1);
    quote(w, s, strlen(s), STRING_HTML);
    append(w, ":", 1);
    w->stack[w->depth] = W_VALUE;
}

void json_str(struct json_w *w, const char *s, size_t n)
{
    if (!w->overflow) {
        before(w);
        quote(w, s, n, STRING_HTML);
    }
}
void json_str_join(struct json_w *w, const struct json_span *parts, size_t count)
{
    if (w->overflow)
        return;
    before(w);
    append(w, "\"", 1);
    for (size_t i = 0; i < count; i++)
        if (parts[i].len)
            append(w, parts[i].value, parts[i].len);
    append(w, "\"", 1);
}

void json_str_plain(struct json_w *w, const char *s, size_t n)
{
    if (!w->overflow) {
        before(w);
        quote(w, s, n, STRING_JSON);
    }
}
void json_base64(struct json_w *w, const uint8_t *p, size_t n, enum json_base64_alphabet alphabet)
{
    if (w->overflow)
        return;
    before(w);
    append(w, "\"", 1);
    for (size_t i = 0; i < n; i += 48) { /* whole 3-byte groups until the last chunk */
        char text[65];
        size_t chunk = n - i < 48 ? n - i : 48;
        if (alphabet == JSON_BASE64_URL)
            base64_encode_as(text, p + i, chunk, BASE64_URL);
        else
            base64_encode(text, p + i, chunk);
        append(w, text, strlen(text));
    }
    append(w, "\"", 1);
}
void json_key_str(struct json_w *w, const char *key, const char *s)
{
    json_key(w, key);
    json_str(w, s, strlen(s));
}
void json_key_bool(struct json_w *w, const char *key, int b)
{
    json_key(w, key);
    json_bool(w, b);
}
void json_key_i64(struct json_w *w, const char *key, int64_t n)
{
    json_key(w, key);
    json_i64(w, n);
}
void json_key_u64(struct json_w *w, const char *key, uint64_t n)
{
    json_key(w, key);
    json_u64(w, n);
}
void json_key_seconds(struct json_w *w, const char *key, uint64_t us)
{
    char text[32];
    size_t n = fmt(text, sizeof text, "%llu.%06llu", (unsigned long long)(us / 1000000),
                   (unsigned long long)(us % 1000000));
    while (text[n - 1] == '0')
        n--;
    if (text[n - 1] == '.')
        n--;
    json_key(w, key);
    json_raw(w, text, n);
}
void json_raw(struct json_w *w, const char *s, size_t n)
{
    if (!w->overflow) {
        before(w);
        append(w, s, n);
    }
}
void json_u64(struct json_w *w, uint64_t n)
{
    if (w->overflow)
        return;
    char b[21];
    size_t len = fmt(b, sizeof b, "%llu", (unsigned long long)n);
    json_raw(w, b, len);
}
void json_i64(struct json_w *w, int64_t n)
{
    if (w->overflow)
        return;
    char b[21];
    size_t len = fmt(b, sizeof b, "%lld", (long long)n);
    json_raw(w, b, len);
}
void json_bool(struct json_w *w, int b)
{
    json_raw(w, b ? "true" : "false", b ? 4 : 5);
}
void json_null(struct json_w *w)
{
    json_raw(w, "null", 4);
}
void json_w_token(struct json_w *w, enum json_tok t, const char *s, size_t n)
{
    switch (t) {
    case JSON_OBJ:
        json_obj(w);
        break;
    case JSON_OBJ_END:
        json_obj_end(w);
        break;
    case JSON_ARR:
        json_arr(w);
        break;
    case JSON_ARR_END:
        json_arr_end(w);
        break;
    case JSON_STR:
        json_str(w, s, n);
        break;
    case JSON_KEY: {
        char key[JSON_KEY_MAX];
        if (n >= sizeof key || memchr(s, 0, n)) {
            w->overflow = 1;
            break;
        }
        memcpy(key, s, n);
        key[n] = 0;
        json_key(w, key);
        break;
    }
    case JSON_TRUE:
        json_bool(w, 1);
        break;
    case JSON_FALSE:
        json_bool(w, 0);
        break;
    case JSON_NULL:
        json_null(w);
        break;
    default:
        json_raw(w, s, n);
        break;
    }
}

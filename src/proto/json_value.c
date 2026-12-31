/* Borrowed values from validated JSON, for readers that need a few fields. */
#include "proto/json_value.h"
#include "base/ascii.h"
#include "base/base64.h"
#include "base/lit.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>

const char *json_value_kind(const char *value)
{
    switch (*value) {
    case '{':
        return "object";
    case '[':
        return "array";
    case '"':
        return "string";
    case 't':
    case 'f':
        return "boolean";
    case 'n':
        return "null";
    default:
        return "number";
    }
}

size_t json_value_pointer_append(char *out, size_t used, size_t cap, const char *key)
{
    if (used >= cap)
        return used;
    if (used + 1 < cap)
        out[used++] = '/';
    for (; *key && used + 1 < cap; key++) {
        if (*key == '~' || *key == '/') {
            if (used + 2 >= cap)
                break;
            out[used++] = '~';
            out[used++] = *key == '~' ? '0' : '1';
        } else
            out[used++] = *key;
    }
    out[used] = 0;
    return used;
}

static size_t whitespace(const char *s, size_t n, size_t i)
{
    while (i < n && ascii_is_json_space((unsigned char)s[i]))
        i++;
    return i;
}

size_t json_value_end(const char *s, size_t n, size_t i)
{
    unsigned depth = 0;
    int quoted = 0;
    for (; i < n; i++) {
        char c = s[i];
        if (quoted) {
            if (c == '\\' && i + 1 < n)
                i++;
            else if (c == '"') {
                quoted = 0;
                if (!depth)
                    return i + 1;
            }
        } else if (c == '"')
            quoted = 1;
        else if (c == '{' || c == '[')
            depth++;
        else if (c == '}' || c == ']') {
            if (!depth)
                return i;
            if (!--depth)
                return i + 1;
        } else if (!depth && (c == ',' || ascii_is_json_space((unsigned char)c)))
            return i;
    }
    return i;
}

struct string_sink {
    char *out;
    size_t cap, len;
    int found;
};
static int string_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct string_sink *v = ctx;
    if (t != JSON_STR || truncated || n >= v->cap)
        return 1;
    memmove(v->out, s, n);
    v->out[n] = 0;
    v->len = n;
    v->found = 1;
    return 0;
}
int json_value_string_n(const char *s, size_t n, char *out, size_t cap, size_t *len)
{
    struct string_sink v = {out, cap, 0, 0};
    struct json_parser p;
    json_init(&p, out, cap, string_token, &v);
    *len = 0;
    if (json_feed(&p, (const uint8_t *)s, n) < 0 || json_feed(&p, NULL, 0) != JSON_DONE ||
        !v.found) {
        if (cap)
            *out = 0;
        return -1;
    }
    *len = v.len;
    return 0;
}

int json_value_string(const char *s, size_t n, char *out, size_t cap)
{
    size_t len;
    return json_value_string_n(s, n, out, cap, &len);
}

int json_value_is_null(const char *s, size_t n)
{
    return n == 4 && !memcmp(s, LIT("null"));
}

int json_value_base64(const char *s, size_t n, uint8_t *dst, size_t cap, size_t *len)
{
    if (n < 2 || s[0] != '"' || s[n - 1] != '"' || memchr(s, '\\', n))
        return -1;
    return base64_decode(dst, cap, s + 1, n - 2, len);
}

int json_value_micros(const char *s, size_t n, uint64_t *out)
{
    size_t i = 0;
    uint64_t v = 0;
    for (; i < n && ascii_is_digit((unsigned char)s[i]) && v <= 1000000; i++)
        v = v * 10 + (uint64_t)(s[i] - '0');
    if (!i || v > 1000000 || (s[0] == '0' && i > 1))
        return -1;
    v *= 1000000;
    if (i < n && s[i] == '.') {
        size_t start = ++i;
        for (uint64_t place = 100000; i < n && ascii_is_digit((unsigned char)s[i]);
             i++, place /= 10)
            v += (uint64_t)(s[i] - '0') * place;
        if (i == start)
            return -1;
    }
    if (i != n)
        return -1;
    *out = v;
    return 0;
}
int json_value_object_or_null(const char *s, size_t n)
{
    size_t i = whitespace(s, n, 0);
    return i < n && (s[i] == '{' || s[i] == 'n') && json_valid(s, n);
}

/* One member or element from cursor on, its key (NULL in an array) still encoded. */
struct entry {
    const char *key, *value;
    size_t key_len, len, end;
};
static int next_entry(const char *s, size_t n, size_t cursor, struct entry *e)
{
    size_t i = whitespace(s, n, cursor);
    if (!cursor && i < n && (s[i] == '{' || s[i] == '['))
        i = whitespace(s, n, i + 1);
    if (i < n && s[i] == ',')
        i = whitespace(s, n, i + 1);
    if (i >= n || s[i] == '}' || s[i] == ']')
        return 0;
    size_t end = json_value_end(s, n, i);
    size_t colon = whitespace(s, n, end);
    e->key = NULL;
    e->key_len = 0;
    if (colon < n && s[colon] == ':') {
        e->key = s + i;
        e->key_len = end - i;
        i = whitespace(s, n, colon + 1);
        end = json_value_end(s, n, i);
    }
    e->value = s + i;
    e->len = end - i;
    e->end = end;
    return 1;
}
const char *json_value_next(const char *s, size_t n, size_t *cursor, char *key, size_t cap,
                            size_t *len)
{
    struct entry e;
    if (!next_entry(s, n, *cursor, &e))
        return NULL;
    if (key && e.key) {
        if (json_value_string(e.key, e.key_len, key, cap))
            return NULL;
    } else if (key && cap)
        key[0] = 0;
    *len = e.len;
    *cursor = e.end;
    return e.value;
}
const char *json_value_item(const char *s, size_t n, size_t *cursor, size_t *len)
{
    return json_value_next(s, n, cursor, NULL, 0, len);
}
const char *json_value_next_key(const char *obj, size_t n, const char *after, char *out, size_t cap,
                                size_t *len)
{
    char key[JSON_KEY_MAX], best[JSON_KEY_MAX];
    const char *value, *chosen = NULL;
    size_t cursor = 0, size;
    while ((value = json_value_next(obj, n, &cursor, key, sizeof key, &size)))
        if ((!after || strcmp(key, after) > 0) && (!chosen || strcmp(key, best) < 0)) {
            memcpy(best, key, strlen(key) + 1);
            chosen = value;
            *len = size;
        }
    size_t key_len = chosen ? strlen(best) : 0;
    if (!chosen || key_len >= cap)
        return NULL;
    memcpy(out, best, key_len + 1);
    return chosen;
}
const char *json_value_member(const char *s, size_t n, const char *key, size_t *len)
{
    char name[512];
    struct entry e;
    for (size_t cursor = 0; next_entry(s, n, cursor, &e); cursor = e.end) {
        if (!e.key)
            name[0] = 0;
        else if (json_value_string(e.key, e.key_len, name, sizeof name))
            continue; /* longer than any key looked up: read on past it, as Go does */
        if (!strcmp(name, key)) {
            *len = e.len;
            return e.value;
        }
    }
    *len = 0;
    return NULL;
}

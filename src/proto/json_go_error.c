/* The text encoding/json gives for input our parser rejected. */
#include "base/fmt.h"
#include "base/hex.h"
#include "proto/json.h"
#include "proto/json_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* One byte as the reference quotes it: QuoteRune for ASCII, \xNN for any other byte (a byte
 * that starts a valid multibyte rune would show as that rune there). */
static void quote_byte(char q[8], unsigned c)
{
    static const char escapes[] = "\a\b\f\n\r\t\v\\'", letters[] = "abfnrtv\\'";
    const char *e = c ? memchr(escapes, (int)c, sizeof escapes - 1) : NULL;
    if (e)
        fmt(q, 8, "'\\%c'", letters[e - escapes]);
    else if (c < 0x20 || c >= 0x7f)
        fmt(q, 8, "'\\x%02x'", c);
    else
        fmt(q, 8, "'%c'", (int)c);
}

/* Where a structural byte was rejected, as the scanner names that place. */
static const char *container_context(enum json_stack_state state)
{
    switch (state) {
    case JSON_STACK_OBJ_FIRST:
    case JSON_STACK_OBJ_NEXT:
        return "looking for beginning of object key string";
    case JSON_STACK_OBJ_COLON:
        return "after object key";
    case JSON_STACK_OBJ_COMMA:
        return "after object key:value pair";
    case JSON_STACK_ARR_COMMA:
        return "after array element";
    case JSON_STACK_DONE:
        return "after top-level value";
    default:
        return "looking for beginning of value";
    }
}

void json_go_error(const struct json_parser *p, char *out, size_t cap)
{
    if (!p->rejected_len) {
        fmt(out, cap, "unexpected end of JSON input");
        return;
    }
    unsigned c = p->rejected[0];
    char q[8], literal[40];
    const char *where = container_context(p->stack[p->depth]);
    switch (p->mode) {
    case JSON_MODE_STRING:
        where = "in string";
        break;
    case JSON_MODE_ESCAPE:
        fmt(out, cap, "invalid escape sequence `\\%c` in string", (int)c);
        return;
    case JSON_MODE_UNICODE: {
        /* The four bytes after \u: the digits read so far (in lower case), then the rest of
         * this feed. */
        const uint8_t value[2] = {(uint8_t)(p->unicode >> 8), (uint8_t)p->unicode};
        char digits[5];
        hex_encode(digits, value, sizeof value);
        size_t shown = 4u - p->digits < p->rejected_len ? 4u - p->digits : p->rejected_len;
        fmt(out, cap, "invalid escape sequence `\\u%s%.*s` in string", digits + 4 - p->digits,
            (int)shown, (const char *)p->rejected);
        return;
    }
    case JSON_MODE_LITERAL: {
        const char *word = json_literal_text(p->tok);
        fmt(literal, sizeof literal, "in literal %s (expecting '%c')", word, word[p->pos - 1]);
        where = literal;
        break;
    }
    case JSON_MODE_NUMBER:
        /* A digit after a leading zero ends the number, so the scanner sees it after the
         * value. */
        if (p->number != JSON_NUMBER_ZERO)
            where = "in numeric literal";
        break;
    default:
        break;
    }
    quote_byte(q, c);
    fmt(out, cap, "invalid character %s %s", q, where);
}

int json_go_error_valid(const char *s, size_t n, char *error, size_t cap)
{
    struct json_parser p;
    if (json_scan(&p, s, n))
        return 1;
    json_go_error(&p, error, cap);
    return 0;
}

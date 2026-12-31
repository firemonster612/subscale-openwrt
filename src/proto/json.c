/* Fixed-memory incremental JSON decoding. */
#include "proto/json.h"
#include "base/ascii.h"
#include "base/hex.h"
#include "base/parse.h"
#include "base/utf8.h"
#include "proto/json_internal.h"
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof((struct json_parser *)0)->stack == JSON_MAX_DEPTH + 1,
               "the parser stack holds the root state and one state per container");

static void save(struct json_parser *p, unsigned c)
{
    if (p->len < p->cap)
        p->scratch[p->len++] = (char)c;
    else
        p->truncated = 1;
}

static void save_rune(struct json_parser *p, uint32_t c)
{
    if (c < 0x80)
        save(p, c);
    else {
        if (c < 0x800)
            save(p, 0xc0 | (c >> 6));
        else {
            if (c < 0x10000)
                save(p, 0xe0 | (c >> 12));
            else {
                save(p, 0xf0 | (c >> 18));
                save(p, 0x80 | ((c >> 12) & 63));
            }
            save(p, 0x80 | ((c >> 6) & 63));
        }
        save(p, 0x80 | (c & 63));
    }
}

static void flush_utf8(struct json_parser *p, int final)
{
    while (p->utf8_len) {
        uint32_t c;
        unsigned n = utf8_decode(p->utf8, p->utf8_len, &c);
        if (!n) {
            if (!final)
                return;
            n = 1;
        }
        save_rune(p, c);
        p->utf8_len -= (uint8_t)n;
        memmove(p->utf8, p->utf8 + n, p->utf8_len);
    }
}

static void flush_surrogate(struct json_parser *p)
{
    if (p->surrogate) {
        save_rune(p, 0xfffd);
        p->surrogate = 0;
    }
}

static int emit(struct json_parser *p, enum json_tok t)
{
    if (p->cb(p->ctx, t, p->scratch, p->len, p->truncated))
        p->error = JSON_ABORT;
    p->len = 0;
    p->truncated = 0;
    return p->error;
}

/* Kept out of line: inlined, the zeroing expands into stores at every caller. */
__attribute__((noinline)) void json_init(struct json_parser *p, char *scratch, size_t cap,
                                         json_cb *cb, void *ctx)
{
    memset(p, 0, sizeof *p);
    p->scratch = scratch;
    p->cap = cap;
    p->cb = cb;
    p->ctx = ctx;
}

static int number_end(struct json_parser *p)
{
    if (p->number != JSON_NUMBER_ZERO && p->number != JSON_NUMBER_INTEGER &&
        p->number != JSON_NUMBER_FRACTION && p->number != JSON_NUMBER_EXP_DIGITS)
        return JSON_INVALID;
    p->mode = JSON_MODE_IDLE;
    return emit(p, JSON_NUM);
}

static int invalid(struct json_parser *p)
{
    p->error = JSON_INVALID;
    return p->error;
}

static int value_start(unsigned c)
{
    return c == '"' || c == '{' || c == '[' || c == '-' || ascii_is_digit(c) || c == 't' ||
        c == 'f' || c == 'n';
}

/* A container's state once its next key or value starts. Only the root is in JSON_STACK_VALUE. */
static const enum json_stack_state after_value[] = {
    [JSON_STACK_VALUE] = JSON_STACK_DONE,         [JSON_STACK_ARR_FIRST] = JSON_STACK_ARR_COMMA,
    [JSON_STACK_ARR_NEXT] = JSON_STACK_ARR_COMMA, [JSON_STACK_OBJ_FIRST] = JSON_STACK_OBJ_COLON,
    [JSON_STACK_OBJ_NEXT] = JSON_STACK_OBJ_COLON, [JSON_STACK_OBJ_VALUE] = JSON_STACK_OBJ_COMMA,
};

static int structural_byte(struct json_parser *p, unsigned c)
{
    if (ascii_is_json_space(c))
        return 0;
    enum json_stack_state expected = p->stack[p->depth];
    if (c == ']' || c == '}') {
        if (!p->depth)
            return invalid(p);
        if (c == ']') {
            if (expected != JSON_STACK_ARR_FIRST && expected != JSON_STACK_ARR_COMMA)
                return invalid(p);
        } else if (expected != JSON_STACK_OBJ_FIRST && expected != JSON_STACK_OBJ_COMMA) {
            return invalid(p);
        }
        p->depth--;
        if (emit(p, c == ']' ? JSON_ARR_END : JSON_OBJ_END))
            return p->error;
        return 0;
    }
    if (expected == JSON_STACK_ARR_COMMA || expected == JSON_STACK_OBJ_COMMA) {
        if (c != ',')
            return invalid(p);
        p->stack[p->depth] =
            expected == JSON_STACK_ARR_COMMA ? JSON_STACK_ARR_NEXT : JSON_STACK_OBJ_NEXT;
        return 0;
    }
    if (expected == JSON_STACK_OBJ_COLON) {
        if (c != ':')
            return invalid(p);
        p->stack[p->depth] = JSON_STACK_OBJ_VALUE;
        return 0;
    }
    if (expected == JSON_STACK_DONE)
        return invalid(p);
    enum json_stack_state next = after_value[expected];
    int key = next == JSON_STACK_OBJ_COLON;
    if ((key && c != '"') || !value_start(c))
        return invalid(p);
    p->stack[p->depth] = next;
    if (c == '"') {
        p->tok = key ? JSON_KEY : JSON_STR;
        p->mode = JSON_MODE_STRING;
    } else if (c == '{' || c == '[') {
        if (p->depth == JSON_MAX_DEPTH)
            return invalid(p);
        p->stack[++p->depth] = c == '{' ? JSON_STACK_OBJ_FIRST : JSON_STACK_ARR_FIRST;
        if (emit(p, c == '{' ? JSON_OBJ : JSON_ARR))
            return p->error;
    } else if (c == '-' || ascii_is_digit(c)) {
        p->mode = JSON_MODE_NUMBER;
        if (c == '-')
            p->number = JSON_NUMBER_MINUS;
        else if (c == '0')
            p->number = JSON_NUMBER_ZERO;
        else
            p->number = JSON_NUMBER_INTEGER;
        save(p, c);
    } else {
        p->mode = JSON_MODE_LITERAL;
        p->pos = 1;
        if (c == 't')
            p->tok = JSON_TRUE;
        else if (c == 'f')
            p->tok = JSON_FALSE;
        else
            p->tok = JSON_NULL;
    }
    return 0;
}

static int string_byte(struct json_parser *p, unsigned c)
{
    if (c < 32)
        return invalid(p);
    if (c == '"' || c == '\\') {
        flush_utf8(p, 1);
        if (c == '\\') {
            p->mode = JSON_MODE_ESCAPE;
            return 0;
        }
        flush_surrogate(p);
        p->mode = JSON_MODE_IDLE;
        if (emit(p, p->tok))
            return p->error;
    } else {
        flush_surrogate(p);
        p->utf8[p->utf8_len++] = (uint8_t)c;
        flush_utf8(p, 0);
    }
    return 0;
}

static int escape_byte(struct json_parser *p, unsigned c)
{
    if (c == 'u') {
        p->mode = JSON_MODE_UNICODE;
        p->unicode = 0;
        p->digits = 0;
        return 0;
    }
    flush_surrogate(p);
    switch (c) {
    case '"':
    case '\\':
    case '/':
        break;
    case 'b':
        c = '\b';
        break;
    case 'f':
        c = '\f';
        break;
    case 'n':
        c = '\n';
        break;
    case 'r':
        c = '\r';
        break;
    case 't':
        c = '\t';
        break;
    default:
        return invalid(p);
    }
    p->mode = JSON_MODE_STRING;
    save(p, c);
    return 0;
}

static int unicode_byte(struct json_parser *p, unsigned c)
{
    int d = hex_digit((int)c);
    if (d < 0)
        return invalid(p);
    p->unicode = (uint16_t)((p->unicode << 4) | d);
    if (++p->digits != 4)
        return 0;
    uint32_t u = p->unicode;
    p->mode = JSON_MODE_STRING;
    if (p->surrogate && u >= 0xdc00 && u <= 0xdfff) {
        u = 0x10000 + ((p->surrogate - 0xd800) << 10) + u - 0xdc00;
        p->surrogate = 0;
    } else {
        flush_surrogate(p);
        if (u >= 0xd800 && u <= 0xdbff) {
            p->surrogate = (uint16_t)u;
            return 0;
        }
        if (u >= 0xdc00 && u <= 0xdfff)
            u = 0xfffd;
    }
    save_rune(p, u);
    return 0;
}

static int literal_byte(struct json_parser *p, unsigned c)
{
    const char *word = json_literal_text(p->tok);
    if (c != (unsigned)word[p->pos++])
        return invalid(p);
    if (!word[p->pos]) {
        p->mode = JSON_MODE_IDLE;
        if (emit(p, p->tok))
            return p->error;
    }
    return 0;
}

static int number_byte(struct json_parser *p, unsigned c)
{
    enum json_number_state state = p->number;
    if (ascii_is_digit(c)) {
        if (state == JSON_NUMBER_ZERO)
            return invalid(p);
        if (state == JSON_NUMBER_MINUS)
            state = c == '0' ? JSON_NUMBER_ZERO : JSON_NUMBER_INTEGER;
        else if (state == JSON_NUMBER_DOT)
            state = JSON_NUMBER_FRACTION;
        else if (state == JSON_NUMBER_EXP || state == JSON_NUMBER_SIGN)
            state = JSON_NUMBER_EXP_DIGITS;
    } else if (c == '.' && (state == JSON_NUMBER_ZERO || state == JSON_NUMBER_INTEGER))
        state = JSON_NUMBER_DOT;
    else if ((c == 'e' || c == 'E') &&
             (state == JSON_NUMBER_ZERO || state == JSON_NUMBER_INTEGER ||
              state == JSON_NUMBER_FRACTION))
        state = JSON_NUMBER_EXP;
    else if ((c == '+' || c == '-') && state == JSON_NUMBER_EXP)
        state = JSON_NUMBER_SIGN;
    else {
        if (number_end(p)) {
            if (p->error)
                return p->error;
            return invalid(p);
        }
        /* The delimiter belongs to the enclosing container. */
        return structural_byte(p, c);
    }
    p->number = state;
    save(p, c);
    return 0;
}

int json_feed(struct json_parser *p, const uint8_t *in, size_t n)
{
    if (p->error)
        return p->error;
    for (size_t i = 0; i < n; i++) {
        unsigned c = in[i];
        int rc;
        switch (p->mode) {
        case JSON_MODE_STRING:
            rc = string_byte(p, c);
            break;
        case JSON_MODE_ESCAPE:
            rc = escape_byte(p, c);
            break;
        case JSON_MODE_UNICODE:
            rc = unicode_byte(p, c);
            break;
        case JSON_MODE_LITERAL:
            rc = literal_byte(p, c);
            break;
        case JSON_MODE_NUMBER:
            rc = number_byte(p, c);
            break;
        case JSON_MODE_IDLE:
        default:
            rc = structural_byte(p, c);
            break;
        }
        if (rc == JSON_INVALID) {
            p->rejected_len = (uint8_t)(n - i < sizeof p->rejected ? n - i : sizeof p->rejected);
            memcpy(p->rejected, in + i, p->rejected_len);
        }
        if (rc)
            return rc;
    }
    if (!n) {
        if (p->mode == JSON_MODE_NUMBER && number_end(p)) {
            if (p->error)
                return p->error;
            return invalid(p);
        }
        if (p->mode != JSON_MODE_IDLE || p->depth || p->stack[0] != JSON_STACK_DONE)
            return invalid(p);
    }
    return p->mode == JSON_MODE_IDLE && !p->depth && p->stack[0] == JSON_STACK_DONE ? JSON_DONE
                                                                                    : JSON_MORE;
}

void json_path_token(struct json_path *p, enum json_tok t, const char *s, size_t n)
{
    if (t == JSON_OBJ || t == JSON_ARR) {
        if (++p->depth < JSON_PATH_DEPTH)
            p->key[p->depth][0] = 0;
    } else if (t == JSON_OBJ_END || t == JSON_ARR_END) {
        p->depth--;
    } else if (t == JSON_KEY && p->depth < JSON_PATH_DEPTH) {
        if (n >= JSON_PATH_KEY)
            n = JSON_PATH_KEY - 1;
        memcpy(p->key[p->depth], s, n);
        p->key[p->depth][n] = 0;
    }
}

int json_parse_u64(const char *s, size_t n, uint64_t *out)
{
    if (n > 1 && s[0] == '0')
        return -1;
    return parse_u64(s, n, 10, out);
}

int json_parse_i64(const char *s, size_t n, int64_t *out)
{
    int neg = n && s[0] == '-';
    uint64_t v;
    if (json_parse_u64(s + neg, n - neg, &v) || v > (uint64_t)INT64_MAX + neg)
        return -1;
    /* Subtract before converting so INT64_MIN's magnitude stays unsigned. */
    if (neg && v)
        *out = -1 - (int64_t)(v - 1);
    else
        *out = (int64_t)v;
    return 0;
}

static int any_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}
int json_scan(struct json_parser *p, const char *s, size_t n)
{
    json_init(p, NULL, 0, any_token, NULL);
    return json_feed(p, (const uint8_t *)s, n) >= 0 && json_feed(p, NULL, 0) == JSON_DONE;
}

int json_valid(const char *s, size_t n)
{
    struct json_parser p;
    return json_scan(&p, s, n);
}

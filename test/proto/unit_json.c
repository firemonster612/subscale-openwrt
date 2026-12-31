/* Exercise incremental JSON through its public tokenizer and writer interfaces. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>

struct observed {
    char bytes[128];
    size_t n;
    unsigned tokens, truncated;
};
static int observe(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct observed *o = ctx;
    o->tokens++;
    o->truncated += truncated;
    if (t == JSON_STR) {
        CHECK(n <= sizeof o->bytes);
        memcpy(o->bytes, s, n);
        o->n = n;
    }
    return 0;
}

static int parse(const char *input, size_t n, size_t split, size_t cap, struct observed *o)
{
    struct json_parser p;
    char scratch[128];
    CHECK(cap <= sizeof scratch);
    json_init(&p, scratch, cap, observe, o);
    for (size_t i = 0; i < n; i += split) {
        size_t count = n - i;
        if (count > split)
            count = split;
        int result = json_feed(&p, (const uint8_t *)input + i, count);
        if (result < 0)
            return result;
    }
    return json_feed(&p, NULL, 0);
}

static int abort_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 1;
}

/* Durations as encoding/json writes time.Duration.Seconds(): shortest digits. */
static void seconds(void)
{
    static const struct {
        uint64_t us;
        const char *json;
    } cases[] = {{0, "{\"S\":0}"},          {1500, "{\"S\":0.0015}"},
                 {1, "{\"S\":0.000001}"},   {2000000, "{\"S\":2}"},
                 {1250000, "{\"S\":1.25}"}, {123456789, "{\"S\":123.456789}"}};
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char out[64];
        struct json_w w;
        json_w_init(&w, out, sizeof out);
        json_obj(&w);
        json_key_seconds(&w, "S", cases[i].us);
        json_obj_end(&w);
        CHECK_INT(w.len, strlen(cases[i].json));
        out[w.len] = 0;
        CHECK_STR(out, cases[i].json);
    }
}

static void validity(void)
{
    static char long_string[200] = "[\"";
    memset(long_string + 2, 'x', 150);
    strcat(long_string, "\"]");
    CHECK(json_valid(long_string, strlen(long_string)) && json_valid("1", 1));
    CHECK(!json_valid("{}x", 3) && !json_valid("{", 1) && !json_valid("", 0));
}
static void tokenizer_splits(void)
{
    const char *input = "{\"k\":[true,false,null,-1.25e+2,\"a\\uD834\\uDD1E\\u0000\"]}";
    for (size_t split = 1; split <= strlen(input); split++) {
        struct observed o = {0};
        CHECK_INT(parse(input, strlen(input), split, 128, &o), JSON_DONE);
        CHECK_INT(o.tokens, 10);
        CHECK(o.n == 6 && memcmp(o.bytes, "a\xf0\x9d\x84\x9e\0", 6) == 0);
    }
}
static void invalid_inputs(void)
{
    const char *bad[] = {"",           " ",          "[",           "{",
                         "[1,]",       "{\"a\":1,}", "[1 2]",       "{1:2}",
                         "{\"a\" 1}",  "{\"a\":}",   "[}",          "{]",
                         "true false", "nullx",      "01",          "-01",
                         "-",          "1.",         "1e",          "1e+",
                         "1e-",        "+1",         ".1",          "NaN",
                         "[/*x*/]",    "tru",        "False",       "\"\n\"",
                         "\"\\q\"",    "\"\\u123\"", "\"\\uXXXX\"", "\"unterminated"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        struct observed o = {0};
        CHECK_ROW(bad[i], parse(bad[i], strlen(bad[i]), 1, 128, &o) == JSON_INVALID);
        o = (struct observed){0};
        CHECK_ROW(bad[i], parse(bad[i], strlen(bad[i]), 999, 128, &o) == JSON_INVALID);
    }
}
static void surrogates(void)
{
    const char broken[] = "\"\xf0\x90\\ud800\\ud800\\udc00\\udc00\"";
    const char repaired[] = "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xf0\x90\x80\x80\xef\xbf\xbd";
    struct observed o = {0};
    CHECK_INT(parse(broken, sizeof broken - 1, 1, 128, &o), JSON_DONE);
    CHECK(o.n == sizeof repaired - 1 && memcmp(o.bytes, repaired, o.n) == 0);
}
static void truncation(void)
{
    for (size_t cap = 0; cap <= 6; cap++) {
        struct observed o = {0};
        CHECK_INT(parse("\"abcdef\"", 8, 1, cap, &o), JSON_DONE);
        CHECK_INT(o.n, cap);
        CHECK(o.truncated == (cap < 6) && o.tokens == 1);
    }
}
static void nesting(void)
{
    char nested[130];
    memset(nested, '[', 65);
    memset(nested + 65, ']', 65);
    struct observed o = {0};
    CHECK_INT(parse(nested + 1, 128, 1, 128, &o), JSON_DONE);
    CHECK_INT(parse(nested, 130, 1, 128, &o), JSON_INVALID);
}
static void parser_states(void)
{
    struct observed o = {0};
    struct json_parser p;
    char scratch[128];
    json_init(&p, scratch, sizeof scratch, abort_token, NULL);
    CHECK_INT(json_feed(&p, (const uint8_t *)"[]", 2), JSON_ABORT);
    CHECK_INT(json_feed(&p, NULL, 0), JSON_ABORT);
    json_init(&p, scratch, sizeof scratch, observe, &o);
    CHECK_INT(json_feed(&p, (const uint8_t *)"1", 1), JSON_MORE);
    CHECK_INT(json_feed(&p, (const uint8_t *)"2", 1), JSON_MORE);
    CHECK_INT(json_feed(&p, NULL, 0), JSON_DONE);
    CHECK_INT(json_feed(&p, (const uint8_t *)" \t\r\n", 4), JSON_DONE);
    CHECK_INT(json_feed(&p, (const uint8_t *)"0", 1), JSON_INVALID);
    o = (struct observed){0};
    json_init(&p, scratch, 3, observe, &o);
    CHECK_INT(json_feed(&p, (const uint8_t *)"\"", 1), JSON_MORE);
    char chunk[128];
    memset(chunk, 'a', sizeof chunk);
    for (unsigned i = 0; i < 1024; i++)
        CHECK_INT(json_feed(&p, (const uint8_t *)chunk, sizeof chunk), JSON_MORE);
    CHECK_INT(json_feed(&p, (const uint8_t *)"\"", 1), JSON_DONE);
    CHECK(o.tokens == 1 && o.truncated == 1 && o.n == 3 && memcmp(o.bytes, "aaa", 3) == 0);
}
static void integers(void)
{
    int64_t si;
    uint64_t ui;
    CHECK(json_parse_i64("-9223372036854775808", 20, &si) == 0 && si == INT64_MIN);
    CHECK(json_parse_i64("9223372036854775807", 19, &si) == 0 && si == INT64_MAX);
    CHECK(json_parse_u64("18446744073709551615", 20, &ui) == 0 && ui == UINT64_MAX);
    CHECK(json_parse_i64("-0", 2, &si) == 0 && si == 0);
    CHECK(json_parse_u64("18446744073709551616", 20, &ui) < 0);
    CHECK(json_parse_i64("9223372036854775808", 19, &si) < 0);
    CHECK(json_parse_i64("-9223372036854775809", 20, &si) < 0);
    const char *not_integer[] = {"", "-", "+1", "01", "-01", "1.0", "1e0", " 1", "1 "};
    for (size_t i = 0; i < sizeof not_integer / sizeof not_integer[0]; i++)
        CHECK_ROW(not_integer[i], json_parse_i64(not_integer[i], strlen(not_integer[i]), &si) < 0);
}
/* The writer's output, NUL-terminated, must be want and not have overflowed. */
static void check_written(const struct json_w *w, char *buf, const char *want)
{
    CHECK(!w->overflow);
    CHECK_INT(w->len, strlen(want));
    buf[w->len] = 0;
    CHECK_STR(buf, want);
}
static void writer(void)
{
    char buf[256];
    struct json_w w;
    json_w_init(&w, buf, sizeof buf);
    json_obj(&w);
    json_key(&w, "a\"");
    json_arr(&w);
    json_i64(&w, INT64_MIN);
    json_u64(&w, UINT64_MAX);
    json_bool(&w, 1);
    json_bool(&w, 0);
    json_null(&w);
    json_obj(&w);
    json_obj_end(&w);
    json_arr_end(&w);
    json_key(&w, "b");
    json_raw(&w, "[1,2]", 5);
    json_obj_end(&w);
    check_written(
        &w, buf,
        "{\"a\\\"\":[-9223372036854775808,18446744073709551615,true,false,null,{}],\"b\":[1,2]}");
}
static void escaping(void)
{
    char buf[256];
    struct json_w w;
    json_w_init(&w, buf, sizeof buf);
    const char chars[] = "<>&\xe2\x80\xa8\xe2\x80\xa9\b\f\n\r\t\x01\0\xff\xef\xbf\xbd";
    json_str(&w, chars, sizeof chars - 1);
    check_written(&w, buf,
                  "\"\\u003c\\u003e\\u0026\\u2028\\u2029\\b\\f\\n\\r\\t\\u0001\\u0000\xef\xbf\xbd"
                  "\xef\xbf\xbd\"");
}
static void overflow(void)
{
    char buf[256];
    struct json_w w;
    json_w_init(&w, buf, 2);
    json_str(&w, "abc", 3);
    CHECK(w.overflow);
    size_t saved_len = w.len;
    char saved = buf[0];
    json_null(&w);
    json_obj(&w);
    json_key(&w, "x");
    json_obj_end(&w);
    CHECK(w.len == saved_len && buf[0] == saved);
    json_w_init(&w, NULL, 0);
    json_null(&w);
    CHECK(w.overflow && !w.len);
}
/* json.Indent, after Go's MarshalIndent output for the same values. */
static void indent(void)
{
    static const struct {
        const char *in, *indent, *want;
    } indents[] = {
        {"{\"a\":[1,{}],\"b\":{\"c\":[]},\"d\":\"x: [\\\"{\"}", "\t",
         "{\n\t\"a\": [\n\t\t1,\n\t\t{}\n\t],\n\t\"b\": {\n\t\t\"c\": []\n\t},\n\t\"d\": \"x: "
         "[\\\"{\"\n}"},
        {"{\n\t\"a\": [\n\t\t1\n\t]\n}\n", "  ", "{\n  \"a\": [\n    1\n  ]\n}"},
        {"[]", "\t", "[]"},
    };
    for (unsigned i = 0; i < sizeof indents / sizeof indents[0]; i++) {
        char out[128];
        size_t n =
            json_indent(out, sizeof out, indents[i].in, strlen(indents[i].in), indents[i].indent);
        CHECK_ROW(indents[i].in, n == strlen(indents[i].want));
        out[n] = 0;
        CHECK_STR(out, indents[i].want);
        CHECK_ROW(indents[i].in,
                  json_indent(out, n - 1, indents[i].in, strlen(indents[i].in),
                              indents[i].indent) == (size_t)-1);
    }
    /* A close bracket with nothing open is malformed, even with an empty indent, whose
     * output would otherwise fit. */
    char out[16];
    CHECK(json_indent(out, sizeof out, "}", 1, "") == (size_t)-1);
    CHECK(json_indent(out, sizeof out, "[]]", 3, "\t") == (size_t)-1);
}

int main(void)
{
    seconds();
    validity();
    tokenizer_splits();
    invalid_inputs();
    surrogates();
    truncation();
    nesting();
    parser_states();
    integers();
    writer();
    escaping();
    overflow();
    indent();
    return 0;
}

/* json_go_error against the errors the reference tailscaled logged for the same state files. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>

static int accept_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}

int main(void)
{
    static const struct {
        const char *in, *want;
    } cases[] = {
        {"not json", "invalid character 'o' in literal null (expecting 'u')"},
        {"", "unexpected end of JSON input"},
        {"  ", "unexpected end of JSON input"},
        {"tru", "unexpected end of JSON input"},
        {"1e+", "unexpected end of JSON input"},
        {"\"\\u12", "unexpected end of JSON input"},
        {"tx", "invalid character 'x' in literal true (expecting 'r')"},
        {"trx", "invalid character 'x' in literal true (expecting 'u')"},
        {"fax", "invalid character 'x' in literal false (expecting 'l')"},
        {"nulx", "invalid character 'x' in literal null (expecting 'l')"},
        {"{\"a\":\"QQ==\"} x", "invalid character 'x' after top-level value"},
        {"{\"a\" 1}", "invalid character '1' after object key"},
        {"{\"a\":1 2}", "invalid character '2' after object key:value pair"},
        {"[1 2]", "invalid character '2' after array element"},
        {"-x", "invalid character 'x' in numeric literal"},
        {"1.x", "invalid character 'x' in numeric literal"},
        {"1ex", "invalid character 'x' in numeric literal"},
        {"01", "invalid character '1' after top-level value"},
        {"1.5x", "invalid character 'x' after top-level value"},
        {"\"a\\q\"", "invalid escape sequence `\\q` in string"},
        {"\"\\u12g\"", "invalid escape sequence `\\u12g\"` in string"},
        {"\"\\u12g", "invalid escape sequence `\\u12g` in string"},
        {"\"a\tb\"", "invalid character '\\t' in string"},
        {"\"a\x01\"", "invalid character '\\x01' in string"},
        {"{,}", "invalid character ',' looking for beginning of object key string"},
        {"{\"a\":1,}", "invalid character '}' looking for beginning of object key string"},
        {"{]", "invalid character ']' looking for beginning of object key string"},
        {"[,]", "invalid character ',' looking for beginning of value"},
        {"[1,]", "invalid character ']' looking for beginning of value"},
        {"{\"a\":}", "invalid character '}' looking for beginning of value"},
        {"[}", "invalid character '}' looking for beginning of value"},
        {"]", "invalid character ']' looking for beginning of value"},
        {"\x01", "invalid character '\\x01' looking for beginning of value"},
        {"\x7f", "invalid character '\\x7f' looking for beginning of value"},
        {"\xa0", "invalid character '\\xa0' looking for beginning of value"},
        {"\xff", "invalid character '\\xff' looking for beginning of value"},
        {"'", "invalid character '\\'' looking for beginning of value"},
        {"\\", "invalid character '\\\\' looking for beginning of value"},
        {"[\"a\" \x80", "invalid character '\\x80' after array element"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct json_parser p;
        char scratch[16], got[128];
        json_init(&p, scratch, sizeof scratch, accept_token, NULL);
        if (json_feed(&p, (const uint8_t *)cases[i].in, strlen(cases[i].in)) >= 0)
            CHECK_ROW(cases[i].in, json_feed(&p, NULL, 0) == JSON_INVALID);
        json_go_error(&p, got, sizeof got);
        CHECK_ROW(cases[i].in, !strcmp(got, cases[i].want));
    }
    return 0;
}

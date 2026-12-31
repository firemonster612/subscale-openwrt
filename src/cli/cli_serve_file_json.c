/* Check service file syntax and locate duplicate names before decoding the version. */
#include "base/ascii.h"
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hujson.h"
#include "base/utf8.h"
#include "cli/cli.h"
#include "cli/cli_serve_file.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int hujson_error(const char *text, size_t off, const char *error)
{
    size_t line = 1, col = 1;
    for (size_t i = 0; i < off; i++)
        if (text[i] == '\n') {
            line++;
            col = 1;
        } else
            col++;
    return cli_fail("hujson: line %zu, column %zu: %s", line, col, error);
}

static const char *parse_location(enum json_stack_state state)
{
    switch (state) {
    case JSON_STACK_OBJ_COLON:
        return "after object name";
    case JSON_STACK_OBJ_COMMA:
        return "after object value (expecting ',' or '}')";
    case JSON_STACK_ARR_COMMA:
        return "after array value (expecting ',' or ']')";
    case JSON_STACK_DONE:
        return "after top-level value";
    default:
        return "at start of value";
    }
}

static const char *parse_eof(const struct json_parser *p)
{
    if (p->mode == JSON_MODE_STRING || p->mode == JSON_MODE_ESCAPE || p->mode == JSON_MODE_UNICODE)
        return "parsing string: unexpected EOF";
    switch (p->stack[p->depth]) {
    case JSON_STACK_OBJ_COLON:
        return "parsing object after name: unexpected EOF";
    case JSON_STACK_OBJ_COMMA:
        return "parsing object after value: unexpected EOF";
    case JSON_STACK_ARR_COMMA:
        return "parsing array after value: unexpected EOF";
    default:
        return "parsing value: unexpected EOF";
    }
}

static int literal_byte(unsigned char c)
{
    return ascii_is_alnum(c) || c == '-' || c == '+' || c == '.';
}

static int invalid_literal(const char *text, size_t len, size_t start)
{
    size_t end = start;
    if (text[start] == '"') {
        for (end++; end < len && text[end] != '"'; end++)
            if (text[end] == '\\' && end + 1 < len)
                end++;
        if (end == len)
            return hujson_error(text, len, "parsing string: unexpected EOF");
        end++;
    } else
        while (end < len && literal_byte((unsigned char)text[end]))
            end++;
    char message[SERVE_JSON_MAX + sizeof "invalid literal: "];
    fmt(message, sizeof message, "invalid literal: %.*s", (int)(end - start), text + start);
    return hujson_error(text, start, message);
}

static int invalid_character(const char *text, size_t len, size_t off, const char *where)
{
    const uint8_t *at = (const uint8_t *)text + off;
    uint32_t rune;
    unsigned width = utf8_decode(at, len - off, &rune);
    char message[128], quoted[16];
    if (!width)
        fmt(quoted, sizeof quoted, "'\\x%02x'", *at);
    else if (rune < 0x20 || (rune >= 0x7f && rune <= 0x9f))
        fmt(quoted, sizeof quoted, "'\\u%04x'", rune);
    else
        fmt(quoted, sizeof quoted, "'%.*s'", (int)width, at);
    fmt(message, sizeof message, "invalid character %s %s", quoted, where);
    return hujson_error(text, off, message);
}

static int ignore_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}

/* Walk the already standardized file again only when the JSON parser rejects its grammar. */
static int report_syntax(const char *text, size_t len)
{
    struct json_parser p;
    json_init(&p, NULL, 0, ignore_token, NULL);
    size_t start = 0;
    for (size_t i = 0; i < len; i++) {
        enum json_mode mode = p.mode;
        enum json_stack_state state = p.stack[p.depth];
        if (mode == JSON_MODE_IDLE && !ascii_is_json_space((unsigned char)text[i]))
            start = i;
        if (json_feed(&p, (const uint8_t *)text + i, 1) >= 0)
            continue;
        if (mode == JSON_MODE_STRING || mode == JSON_MODE_ESCAPE || mode == JSON_MODE_UNICODE ||
            (mode == JSON_MODE_NUMBER && literal_byte((unsigned char)text[i])) ||
            mode == JSON_MODE_LITERAL)
            return invalid_literal(text, len, start);
        if ((state == JSON_STACK_OBJ_FIRST || state == JSON_STACK_OBJ_NEXT) &&
            (literal_byte((unsigned char)text[i]) || text[i] == '[' || text[i] == '{'))
            return invalid_character(text, len, i, "at start of object name");
        if ((state == JSON_STACK_VALUE || state == JSON_STACK_OBJ_VALUE ||
             state == JSON_STACK_ARR_FIRST || state == JSON_STACK_ARR_NEXT) &&
            literal_byte((unsigned char)text[i]))
            return invalid_literal(text, len, i);
        return invalid_character(text, len, i, parse_location(state));
    }
    if (p.mode == JSON_MODE_NUMBER || p.mode == JSON_MODE_LITERAL)
        return invalid_literal(text, len, start);
    return hujson_error(text, len, parse_eof(&p));
}

static int bounded_token(void *ctx, enum json_tok tok, const char *s, size_t n, int truncated)
{
    (void)ctx;
    return truncated || (tok == JSON_KEY && (n >= SERVE_KEY_MAX || memchr(s, 0, n)));
}

/* jsontext rejects duplicate names even inside members ignored by the version probe. */
static int duplicates(struct serve_view v, char *pointer, size_t used)
{
    size_t pos = 0;
    unsigned index = 0;
    char key[SERVE_KEY_MAX];
    struct serve_view at;
    while ((at = serve_config_next(v, &pos, key)).json) {
        if (*v.json == '{') {
            struct serve_view first = serve_config_member(v, key);
            if (first.json != at.json) {
                char quoted[4 * SERVE_KEY_MAX + 3];
                flag_quote(quoted, sizeof quoted, key);
                cli_fail("jsontext: duplicate object member name %s", quoted);
                return used ? cli_fail("%s within \"%s\"", cli_error_text(), pointer) : 1;
            }
        } else
            fmt(key, sizeof key, "%u", index++);
        if (*at.json == '{' || *at.json == '[') {
            size_t next = json_value_pointer_append(pointer, used, CLI_SERVE_FILE_POINTER_MAX, key);
            if (duplicates(at, pointer, next))
                return 1;
            pointer[used] = 0;
        }
    }
    return 0;
}

int cli_serve_file_scan(char *text, size_t len, struct serve_view *root)
{
    size_t off = 0;
    const char *err = hujson_standardize_error(text, len, &off);
    if (err)
        return hujson_error(text, off, err);
    struct json_parser p;
    char scratch[SERVE_JSON_MAX];
    json_init(&p, scratch, sizeof scratch, bounded_token, NULL);
    int rc = json_feed(&p, (const uint8_t *)text, len);
    if (rc >= 0)
        rc = json_feed(&p, NULL, 0);
    if (rc == JSON_ABORT)
        return cli_fail("services config exceeds CLI limit");
    if (rc != JSON_DONE) {
        if (UTS_HAS_HUJSONCONF)
            return report_syntax(text, len);
        json_go_error(&p, scratch, sizeof scratch);
        return cli_fail("could not parse config file version: jsontext: %s", scratch);
    }
    while (len && ascii_is_json_space((unsigned char)*text)) {
        text++;
        len--;
    }
    *root = (struct serve_view){text, json_value_end(text, len, 0)};
    char pointer[CLI_SERVE_FILE_POINTER_MAX] = "";
    if (duplicates(*root, pointer, 0))
        return cli_fail("could not parse config file version: %s", cli_error_text());
    return 0;
}

/* Caller-owned streaming JSON tokens, their paths, and integers in JSON's grammar. */
#ifndef SUBSCALE_JSON_H
#define SUBSCALE_JSON_H
#include <stddef.h>
#include <stdint.h>
enum json_tok {
    JSON_OBJ,
    JSON_OBJ_END,
    JSON_ARR,
    JSON_ARR_END,
    JSON_KEY,
    JSON_STR,
    JSON_NUM,
    JSON_TRUE,
    JSON_FALSE,
    JSON_NULL
};
enum {
    JSON_MORE,
    JSON_DONE,
    JSON_INVALID = -1,
    JSON_ABORT = -2
};
/* Text borrows scratch during the callback; length-delimited, may contain NUL.
 * A truncated token contains exactly its first cap bytes. Nonzero aborts. */
typedef int json_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated);
enum {
    JSON_MAX_DEPTH = 64
};
/* The parser's states are packed to one byte each (a GCC extension clang shares) and its token
 * is an 8-bit field, so struct json_parser, embedded in many structs, stays 128 bytes. */
enum __attribute__((packed)) json_stack_state {
    JSON_STACK_VALUE,
    JSON_STACK_ARR_FIRST,
    JSON_STACK_ARR_NEXT,
    JSON_STACK_ARR_COMMA,
    JSON_STACK_OBJ_FIRST,
    JSON_STACK_OBJ_NEXT,
    JSON_STACK_OBJ_COLON,
    JSON_STACK_OBJ_VALUE,
    JSON_STACK_OBJ_COMMA,
    JSON_STACK_DONE
};
enum __attribute__((packed)) json_mode {
    JSON_MODE_IDLE,
    JSON_MODE_STRING,
    JSON_MODE_ESCAPE,
    JSON_MODE_UNICODE,
    JSON_MODE_NUMBER,
    JSON_MODE_LITERAL
};
enum __attribute__((packed)) json_number_state {
    JSON_NUMBER_MINUS,
    JSON_NUMBER_ZERO,
    JSON_NUMBER_INTEGER,
    JSON_NUMBER_DOT,
    JSON_NUMBER_FRACTION,
    JSON_NUMBER_EXP,
    JSON_NUMBER_SIGN,
    JSON_NUMBER_EXP_DIGITS
};

struct json_parser {
    char *scratch;
    size_t cap, len;
    json_cb *cb;
    void *ctx;
    uint16_t unicode, surrogate;
    enum json_stack_state stack[JSON_MAX_DEPTH + 1];
    uint8_t depth;
    enum json_mode mode;
    enum json_tok tok : 8;
    enum json_number_state number;
    uint8_t digits, pos;
    uint8_t utf8[4], utf8_len, truncated;
    int8_t error;
    /* After JSON_INVALID: the rejected byte and up to three after it from the same feed;
     * none when the input ended early. */
    uint8_t rejected[4], rejected_len;
};
void json_init(struct json_parser *p, char *scratch, size_t cap, json_cb *cb, void *ctx);
/* Feed all bytes, even after DONE, to reject trailing data. A zero-length feed
 * signals EOF, finalizes numbers and rejects incomplete documents. */
int json_feed(struct json_parser *p, const uint8_t *in, size_t n);
/* json.Unmarshal's error for input p rejected with JSON_INVALID, in the words of the
 * reference's encoding/json (Go's v2-backed v1). Writes at most cap bytes with a NUL. */
void json_go_error(const struct json_parser *p, char *out, size_t cap);
/* Whether s holds exactly one well-formed JSON value; strings may be any length. */
int json_valid(const char *s, size_t n);
/* As json_valid, with encoding/json's syntax error on failure. */
int json_go_error_valid(const char *s, size_t n, char *error, size_t cap);
/* Where a token stream is: depth counts open containers and key[d] is the
 * current key inside the container at depth d ("" in arrays). A json_cb calls
 * json_path_token first: an opened container's own key is then key[depth-1],
 * a scalar's key[depth]. Keys are cut to fit; deeper levels keep no key. */
enum {
    JSON_PATH_DEPTH = 8,
    JSON_PATH_KEY = 80
};
struct json_path {
    int depth;
    char key[JSON_PATH_DEPTH][JSON_PATH_KEY];
};
void json_path_token(struct json_path *p, enum json_tok t, const char *s, size_t n);
/* Strict decimal integer grammar and range; return 0 on success, -1 on error. */
int json_parse_i64(const char *s, size_t n, int64_t *out);
int json_parse_u64(const char *s, size_t n, uint64_t *out);
/* The longest object key, with its NUL, that the writer re-encodes and the walker sorts. */
enum {
    JSON_KEY_MAX = 2049
};
#endif

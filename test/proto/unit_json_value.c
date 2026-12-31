/* Borrowed JSON members preserve nested values, escapes and surrounding whitespace,
 * json_value_next_key walks keys in byte order, and json_value_micros reads decimals. */
#include "../support/check.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

static uint64_t micros(const char *s)
{
    uint64_t v = UINT64_MAX;
    return json_value_micros(s, strlen(s), &v) ? UINT64_MAX : v;
}

int main(void)
{
    const char text[] =
        " \n{\"a\":[{\"x\":\"a\\\"}b\"},true],\"escaped\\u0020key\":\"a\\n\\u03bb\",\"n\":null}";
    size_t n;
    const char *v = json_value_member(text, sizeof text - 1, "a", &n);
    CHECK(v && n == strlen("[{\"x\":\"a\\\"}b\"},true]"));
    size_t cursor = 0, len;
    const char *first = json_value_next(v, n, &cursor, NULL, 0, &len);
    CHECK(first && len == strlen("{\"x\":\"a\\\"}b\"}"));
    CHECK(json_value_next(v, n, &cursor, NULL, 0, &len) && len == 4);
    CHECK(!json_value_next(v, n, &cursor, NULL, 0, &len));
    v = json_value_member(text, sizeof text - 1, "escaped key", &n);
    char out[16];
    CHECK(v && !json_value_string(v, n, out, sizeof out));
    CHECK_STR(out, "a\n\xce\xbb");
    CHECK(json_value_string(v, n, out, 2) < 0);
    const char long_text[] = "\"0123456789abcdef\"";
    char small[8];
    memset(small, 'x', sizeof small);
    CHECK(json_value_string(long_text, sizeof long_text - 1, small, sizeof small) < 0);
    CHECK(!small[0]);
    CHECK(!json_value_member(text, sizeof text - 1, "missing", &n) && !n);
    v = json_value_member(text, sizeof text - 1, "n", &n);
    CHECK(v && n == 4 && !memcmp(v, "null", n));
    CHECK(json_value_string(v, n, out, sizeof out) < 0);

    /* A key too long to decode does not hide the members after it. */
    static const char tail[] = "\":1,\"after\":2}";
    static char hidden[2 + 600 + sizeof tail] = "{\"";
    memset(hidden + 2, 'k', 600);
    memcpy(hidden + 2 + 600, tail, sizeof tail);
    v = json_value_member(hidden, strlen(hidden), "after", &n);
    CHECK(v && n == 1 && *v == '2');

    const char keys[] = "{\"b\":2,\"\":0,\"a\\u0062\":3,\"a\":1}";
    char key[8];
    const char *order[] = {"", "a", "ab", "b"}, *after = NULL;
    for (size_t i = 0; i < 4; i++, after = key) {
        v = json_value_next_key(keys, sizeof keys - 1, after, key, sizeof key, &n);
        CHECK(v && n == 1 && !strcmp(key, order[i]));
    }
    CHECK(!json_value_next_key(keys, sizeof keys - 1, after, key, sizeof key, &n));
    CHECK(!json_value_next_key(keys, sizeof keys - 1, "a", key, 2, &n));

    CHECK(micros("2") == 2000000 && micros("0.25") == 250000 && micros("0") == 0);
    CHECK(micros("1.0000019") == 1000001 && micros("1000000") == 1000000000000);
    const char *bad[] = {"", "-1", "01", "1.", ".5", "1e3", "2.5x", "1000001", "\"1\""};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(micros(bad[i]) == UINT64_MAX);
    return 0;
}

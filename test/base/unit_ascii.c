/* ASCII classes end at their letters and digits, case mapping leaves other bytes alone, and
 * trimming takes Go's ASCII space from both ends. */
#include "../support/check.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include <string.h>

int main(void)
{
    CHECK(ascii_is_alnum('a') && ascii_is_alnum('Z') && ascii_is_alnum('0') && ascii_is_alnum('9'));
    CHECK(!ascii_is_alnum('@') && !ascii_is_alnum('[') && !ascii_is_alnum('`') &&
          !ascii_is_alnum('{') && !ascii_is_alnum('/') && !ascii_is_alnum(':') &&
          !ascii_is_alnum((char)0xc3));
    CHECK(ascii_is_alpha('q') && !ascii_is_alpha('5'));
    char text[] = "MiXeD-\xc3\x89 9";
    ascii_lower_in_place(text);
    CHECK_STR(text, "mixed-\xc3\x89 9");
    CHECK(ascii_to_upper('a') == 'A' && ascii_to_upper('{') == '{' && ascii_to_lower('@') == '@');
    for (int c = 1; c < 128; c++)
        CHECK(ascii_is_space((char)c) == (c == ' ' || (c >= '\t' && c <= '\r')));
    const char *s = " \t\v\f\r\nkey value\n\r ";
    size_t n = ascii_trim_space(&s, strlen(s));
    CHECK(n == 9 && !memcmp(s, "key value", 9));
    s = " \n";
    CHECK(ascii_trim_space(&s, 2) == 0);
    return 0;
}

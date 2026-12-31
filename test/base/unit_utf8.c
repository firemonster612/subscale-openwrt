/* One rune decodes to its width; invalid bytes, overlong forms and surrogates take one byte as
 * U+FFFD, and a valid start cut off by the end takes none. */
#include "../support/check.h"
#include "base/utf8.h"
#include <stdint.h>

static unsigned decode(const char *s, size_t n, uint32_t *cp)
{
    return utf8_decode((const uint8_t *)s, n, cp);
}

int main(void)
{
    uint32_t cp;
    CHECK(decode("A", 1, &cp) == 1 && cp == 'A' && utf8_valid(1, cp));
    CHECK(decode("\xc3\xa9", 2, &cp) == 2 && cp == 0xe9 && utf8_valid(2, cp));
    CHECK(decode("\xe2\x82\xac", 3, &cp) == 3 && cp == 0x20ac);
    CHECK(decode("\xf0\x9f\x98\x80", 4, &cp) == 4 && cp == 0x1f600);
    CHECK(decode("\xef\xbf\xbd", 3, &cp) == 3 && cp == 0xfffd && utf8_valid(3, cp));
    const char *invalid[] = {"\x80", "\xc0\xaf", "\xe0\x80\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80",
                             "\xff", "\xc3("};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
        unsigned width = decode(invalid[i], 4, &cp);
        CHECK(width == 1 && cp == 0xfffd && !utf8_valid(width, cp));
    }
    CHECK(decode("\xe2\x82", 2, &cp) == 0 && !utf8_valid(0, cp));
    return 0;
}

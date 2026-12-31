/* HuJSON to standard JSON in place: comments and trailing commas become spaces. */
#include "base/hujson.h"
#include "base/ascii.h"
#include "base/utf8.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The index just past the comment opening at s[i], or 0 when it never ends: a line comment
 * ends with its newline, as hujson.Parse requires even at the end of the text. */
static size_t comment_end(const char *s, size_t i, size_t n)
{
    int line = s[i + 1] == '/';
    for (i += 2; i < n; i++) {
        if (line && s[i] == '\n')
            return i + 1;
        if (!line && s[i] == '*' && i + 1 < n && s[i + 1] == '/')
            return i + 2;
    }
    return 0;
}
/* A comma before '}' or ']' becomes a space; one with no value before it is an error. */
static void drop_trailing_comma(char *s, size_t i, size_t n)
{
    size_t next = i + 1, last = i;
    while (next < n && ascii_is_json_space((unsigned char)s[next]))
        next++;
    if (next == n || (s[next] != '}' && s[next] != ']'))
        return;
    while (last && ascii_is_json_space((unsigned char)s[last - 1]))
        last--;
    if (last && !strchr("[{,:", s[last - 1]))
        s[i] = ' ';
}

static const char *check_comment(const char *s, size_t start, size_t end, size_t *offset)
{
    for (size_t pos = start + 2; pos < end;) {
        uint32_t rune;
        unsigned bytes = utf8_decode((const uint8_t *)s + pos, end - pos, &rune);
        if (!bytes) {
            *offset = start;
            return "invalid UTF-8 in comment";
        }
        if (s[start + 1] == '/' && (rune == 0x2028 || rune == 0x2029)) {
            *offset = pos;
            return rune == 0x2028 ? "invalid character '\\u2028' in line comment"
                                  : "invalid character '\\u2029' in line comment";
        }
        pos += bytes;
    }
    return NULL;
}

const char *hujson_standardize_error(char *s, size_t n, size_t *offset)
{
    int quoted = 0, escape = 0;
    for (size_t i = 0; i < n; i++) {
        if (quoted) {
            if (!escape && s[i] == '"')
                quoted = 0;
            escape = !escape && s[i] == '\\';
            continue;
        }
        if (s[i] == '"') {
            quoted = 1;
            continue;
        }
        if (s[i] != '/' || i + 1 == n || (s[i + 1] != '/' && s[i + 1] != '*'))
            continue;
        size_t end = comment_end(s, i, n);
        if (!end) {
            *offset = i;
            return "parsing comment: unexpected EOF";
        }
        const char *err = check_comment(s, i, end, offset);
        if (err)
            return err;
        /* hujson's Standardize keeps a comment's whitespace, so line numbers hold. */
        for (; i < end; i++)
            if (!ascii_is_json_space((unsigned char)s[i]))
                s[i] = ' ';
        i--;
    }
    quoted = escape = 0;
    for (size_t i = 0; i < n; i++) {
        if (!quoted && s[i] == ',')
            drop_trailing_comma(s, i, n);
        if (!escape && s[i] == '"')
            quoted = !quoted;
        escape = quoted && !escape && s[i] == '\\';
    }
    return NULL;
}

/* Bounded XML document validation for unauthenticated input, reporting elements to a handler. */
#include "proto/xml.h"
#include "base/ascii.h"
#include "base/lit.h"
#include "base/parse.h"
#include "base/utf8.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

static int namechar(unsigned c)
{
    return ascii_is_alnum(c) || c == '_' || c == ':' || c == '-' || c == '.';
}
static int firstchar(unsigned c)
{
    return ascii_is_alpha(c) || c == '_';
}
static size_t name_end(const char *s, size_t i, size_t end)
{
    if (i == end || !firstchar((unsigned char)s[i]))
        return i;
    unsigned colons = 0;
    size_t start = i++;
    while (i < end && namechar((unsigned char)s[i])) {
        if (s[i] == ':' && (++colons > 1 || i + 1 == end || !firstchar((unsigned char)s[i + 1])))
            return start;
        i++;
    }
    return i;
}
static size_t skip_space(const char *doc, size_t n, size_t i)
{
    while (i < n && ascii_is_json_space((unsigned char)doc[i]))
        i++;
    return i;
}
/* XML declarations are deliberately limited to XML 1.0 in UTF-8. */
static size_t declaration(const char *s, size_t n)
{
    size_t i = 5;
    unsigned previous = 0;
    while (i < n && ascii_is_json_space((unsigned char)s[i])) {
        i = skip_space(s, n, i);
        if (s[i] == '?')
            break;
        size_t start = i, end = name_end(s, i, n);
        if (end == start)
            return 0;
        size_t len = end - start;
        unsigned field = 0;
        if (len == 7 && !memcmp(s + start, LIT("version")))
            field = 1;
        else if (len == 8 && !memcmp(s + start, LIT("encoding")))
            field = 2;
        else if (len == 10 && !memcmp(s + start, LIT("standalone")))
            field = 3;
        if (!field || field <= previous || (!previous && field != 1))
            return 0;
        previous = field;
        i = end;
        i = skip_space(s, n, i);
        if (s[i++] != '=')
            return 0;
        i = skip_space(s, n, i);
        char quote = s[i++];
        if (quote != '\'' && quote != '"')
            return 0;
        start = i;
        while (i < n && s[i] != quote)
            i++;
        if (i == n)
            return 0;
        size_t k = i - start;
        if ((field == 1 && (k != 3 || memcmp(s + start, LIT("1.0")) != 0)) ||
            (field == 2 && (k != 5 || strncasecmp(s + start, "UTF-8", 5) != 0)) ||
            (field == 3 &&
             !((k == 3 && !memcmp(s + start, LIT("yes"))) ||
               (k == 2 && !memcmp(s + start, LIT("no"))))))
            return 0;
        i++;
    }
    return previous && i + 1 < n && s[i] == '?' && s[i + 1] == '>' ? i + 2 : 0;
}
/* Decode a character reference into UTF-8. */
static size_t reference(const char *s, size_t n, char out[4], uint32_t *rune)
{
    static const struct {
        char name[5], value;
    } entities[] = {{"amp", '&'}, {"lt", '<'}, {"gt", '>'}, {"quot", '"'}, {"apos", '\''}};
    if (n > 1 && *s == '#') {
        uint64_t v;
        int hex = n > 2 && s[1] == 'x';
        if (parse_u64(s + 1 + hex, n - 1 - (size_t)hex, hex ? 16 : 10, &v) || v > 0x10ffff)
            return 0;
        uint32_t c = (uint32_t)v;
        *rune = c;
        if (c < 128) {
            out[0] = (char)c;
            return 1;
        }
        size_t width = 4;
        if (c < 0x800)
            width = 2;
        else if (c < 0x10000)
            width = 3;
        for (size_t i = width - 1; i > 0; i--) {
            out[i] = (char)(0x80 | (c & 63));
            c >>= 6;
        }
        out[0] = (char)((0xffu << (8 - width)) | c);
        return width;
    }
    for (size_t i = 0; i < sizeof entities / sizeof entities[0]; i++)
        if (n == strlen(entities[i].name) && !memcmp(s, entities[i].name, n)) {
            *rune = (unsigned char)entities[i].value;
            out[0] = entities[i].value;
            return 1;
        }
    return 0;
}

/* Validate UTF-8 and XML characters even in fields we do not retain. */
static int text(char *out, size_t *len, size_t cap, const char *s, size_t n, int raw)
{
    while (n) {
        uint32_t c = (unsigned char)*s;
        const char *bytes = s;
        char decoded[4];
        size_t width, consumed;
        if (c == '&' && !raw) {
            const char *end = memchr(s + 1, ';', n - 1);
            if (!end || end - s > 13)
                return -1;
            width = reference(s + 1, (size_t)(end - s - 1), decoded, &c);
            if (!width)
                return -1;
            bytes = decoded;
            consumed = (size_t)(end - s) + 1;
        } else {
            if (c == '<' && !raw)
                return -1;
            width = utf8_decode((const uint8_t *)s, n, &c);
            if (!utf8_valid(width, c))
                return -1;
            consumed = width;
        }
        if ((!ascii_is_json_space(c) && c < 32) || (c >= 0xd800 && c <= 0xdfff) || c == 0xfffe ||
            c == 0xffff)
            return -1;
        if (c == '\r' && bytes == s) { /* XML reads a written CR or CRLF as LF */
            bytes = "\n";
            width = n > 1 && s[1] == '\n' ? 0 : 1;
        }
        if (out) {
            if (*len + width >= cap)
                return -1;
            memcpy(out + *len, bytes, width);
            *len += width;
        }
        s += consumed;
        n -= consumed;
    }
    return 0;
}
static size_t instruction(const char *s, size_t n, int at_start)
{
    size_t target = name_end(s, 2, n);
    if (target == 2 || target == n || target - 2 > 63)
        return 0;
    if (target == 5 && !strncasecmp(s + 2, "xml", 3))
        return at_start && !memcmp(s + 2, LIT("xml")) ? declaration(s, n) : 0;
    const char *data = s + target, *end = strstr(data, "?>");
    size_t ignored = 0;
    if (!end || (end != data && !ascii_is_json_space((unsigned char)*data)) ||
        text(NULL, &ignored, 0, data, (size_t)(end - data), 1))
        return 0;
    return (size_t)(end - s) + 2;
}
/* One document in progress. Offsets borrow the bounded document: no input-dependent
 * allocation. */
struct scanner {
    const char *doc;
    size_t n, pos;
    const struct xml_handler *h;
    void *ctx;
    uint16_t starts[XML_DEPTH_MAX], lengths[XML_DEPTH_MAX];
    unsigned depth, roots;
    int field; /* what start returned for the open element whose text is captured */
    char value[XML_VALUE_MAX];
    size_t vlen;
};

/* Character data up to the next markup: whitespace only outside the root. */
static int chars(struct scanner *s)
{
    const char *c = s->doc + s->pos, *end = memchr(c, '<', s->n - s->pos);
    size_t n = end ? (size_t)(end - c) : s->n - s->pos;
    if (!s->depth) {
        for (size_t i = 0; i < n; i++)
            if (!ascii_is_json_space((unsigned char)c[i]))
                return -1;
    }
    const char *cdata_end = n >= 3 ? strstr(c, "]]>") : NULL;
    if (cdata_end && (!end || cdata_end < end))
        return -1;
    if (text(s->field ? s->value : NULL, &s->vlen, sizeof s->value, c, n, 0))
        return -1;
    s->pos += n;
    return 0;
}

/* A comment, CDATA section or processing instruction at pos: 1 when consumed, 0 when the
 * markup is a tag, -1 when it is malformed. */
static int special(struct scanner *s, size_t bom)
{
    const char *c = s->doc + s->pos;
    if (!strncmp(c, LIT("<!--"))) {
        const char *end = strstr(c + 4, "--");
        size_t ignored = 0;
        if (!end || strncmp(end, LIT("-->")) != 0 ||
            text(NULL, &ignored, 0, c + 4, (size_t)(end - c - 4), 1))
            return -1;
        s->pos = (size_t)(end - s->doc) + 3;
        return 1;
    }
    if (!strncmp(c, LIT("<![CDATA["))) {
        const char *end = strstr(c + 9, "]]>");
        if (!s->depth || !end ||
            text(s->field ? s->value : NULL, &s->vlen, sizeof s->value, c + 9,
                 (size_t)(end - c - 9), 1))
            return -1;
        s->pos = (size_t)(end - s->doc) + 3;
        return 1;
    }
    if (!strncmp(c, LIT("<?"))) {
        size_t n = instruction(c, s->n - s->pos, s->pos == bom);
        if (!n)
            return -1;
        s->pos += n;
        return 1;
    }
    return 0;
}

/* Attributes after a start tag's name at *i: unique names and valid quoted values. */
static int attributes(const struct scanner *s, size_t *at)
{
    uint16_t names[16], lengths[16];
    unsigned count = 0;
    size_t i = *at;
    while (i < s->n && ascii_is_json_space((unsigned char)s->doc[i])) {
        i = skip_space(s->doc, s->n, i);
        if (s->doc[i] == '/' || s->doc[i] == '>')
            break;
        size_t a = i;
        i = name_end(s->doc, i, s->n);
        size_t len = i - a;
        if (!len || len > 63 || count == 16)
            return -1;
        for (unsigned j = 0; j < count; j++)
            if (lengths[j] == len && !memcmp(s->doc + names[j], s->doc + a, len))
                return -1;
        names[count] = (uint16_t)a;
        lengths[count++] = (uint16_t)len;
        i = skip_space(s->doc, s->n, i);
        if (s->doc[i++] != '=')
            return -1;
        i = skip_space(s->doc, s->n, i);
        char quote = s->doc[i++];
        if (quote != '\'' && quote != '"')
            return -1;
        a = i;
        while (i < s->n && s->doc[i] != quote)
            i++;
        size_t ignored = 0;
        if (i == s->n || text(NULL, &ignored, 0, s->doc + a, i - a, 0))
            return -1;
        i++;
    }
    *at = i;
    return 0;
}

/* Close the innermost element, whose tag ends at the '>' at i. */
static int close_element(struct scanner *s, size_t i)
{
    int field = s->field;
    s->field = 0;
    if (field)
        s->value[s->vlen] = 0;
    if (s->h->end(s->ctx, s->depth, field, field ? s->value : NULL, field ? s->vlen : 0))
        return -1;
    s->depth--;
    s->pos = i + 1;
    return 0;
}

/* A start tag whose name of len bytes begins at start, and whose attributes begin at i. */
static int open_element(struct scanner *s, size_t start, size_t len, size_t i)
{
    if (attributes(s, &i))
        return -1;
    int empty = s->doc[i] == '/';
    if (empty)
        i++;
    if (s->doc[i] != '>' || s->depth == XML_DEPTH_MAX || s->field)
        return -1;
    if (!s->depth && ++s->roots != 1)
        return -1;
    s->starts[s->depth] = (uint16_t)start;
    s->lengths[s->depth++] = (uint16_t)len;
    const char *name = s->doc + start, *colon = memchr(name, ':', len);
    if (colon) {
        len -= (size_t)(colon + 1 - name);
        name = colon + 1;
    }
    s->field = s->h->start(s->ctx, s->depth, name, len);
    if (s->field < 0)
        return -1;
    if (s->field)
        s->vlen = 0;
    if (!empty) {
        s->pos = i + 1;
        return 0;
    }
    /* Empty elements follow the same close path, without recursion. */
    return close_element(s, i);
}

static int tag(struct scanner *s)
{
    size_t i = s->pos + 1;
    int close = s->doc[i] == '/';
    i += (size_t)close;
    size_t start = i;
    i = name_end(s->doc, i, s->n);
    size_t len = i - start;
    if (!len || len > 63)
        return -1;
    if (!close)
        return open_element(s, start, len, i);
    i = skip_space(s->doc, s->n, i);
    if (s->doc[i] != '>' || !s->depth || s->lengths[s->depth - 1] != len ||
        memcmp(s->doc + s->starts[s->depth - 1], s->doc + start, len) != 0)
        return -1;
    return close_element(s, i);
}

int xml_scan(const char *doc, size_t n, const struct xml_handler *h, void *ctx)
{
    if (!n || n > XML_DOC_MAX)
        return -1;
    struct scanner s = {.doc = doc, .n = n, .h = h, .ctx = ctx};
    size_t bom = n >= 3 && !memcmp(doc, LIT("\xef\xbb\xbf")) ? 3 : 0;
    s.pos = bom;
    while (s.pos < n) {
        int rc;
        if (doc[s.pos] != '<')
            rc = chars(&s);
        else {
            rc = special(&s, bom);
            if (!rc)
                rc = tag(&s);
        }
        if (rc < 0)
            return -1;
    }
    return s.depth || s.roots != 1 ? -1 : 0;
}

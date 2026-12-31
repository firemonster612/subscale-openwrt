/* xml_scan at its interface: the events a handler sees, the text it captures as Go's
 * encoding/xml reads it, and the documents and bounds it rejects. The xml_scan oracle op
 * compares it with encoding/xml on generated and damaged documents. */
#include "../support/check.h"
#include "base/fmt.h"
#include "proto/xml.h"
#include <stdarg.h>
#include <string.h>

/* Each event in order: "<depth name" for a start, ">depth" for an end, with the captured
 * text in brackets. The handler captures elements named v and rejects those named no. */
static char trace[1024];
static size_t traced;

static void note(const char *f, ...) __attribute__((format(printf, 1, 2)));
static void note(const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    traced += vfmt(trace + traced, sizeof trace - traced, f, ap);
    va_end(ap);
    if (traced >= sizeof trace)
        traced = sizeof trace - 1;
}

static int start(void *ctx, unsigned depth, const char *name, size_t len)
{
    (void)ctx;
    note("<%u %.*s ", depth, (int)len, name);
    if (len == 2 && !memcmp(name, "no", 2))
        return -1;
    return len == 1 && *name == 'v';
}
static int end(void *ctx, unsigned depth, int field, const char *text, size_t len)
{
    (void)ctx;
    CHECK(!field || strlen(text) == len);
    if (field)
        note(">%u[%s] ", depth, text);
    else
        note(">%u ", depth);
    return 0;
}
static const struct xml_handler handler = {start, end};

static int scan(const char *doc)
{
    traced = 0;
    trace[0] = 0;
    return xml_scan(doc, strlen(doc), &handler, NULL);
}

static void test_events(void)
{
    CHECK_INT(scan("\xef\xbb\xbf<?xml version='1.0' encoding=\"utf-8\" standalone='no'?>\n"
                   "<s:root a=\"1\" s:b='2'><v>x</v><b><v/></b><!-- c --><?pi data?></s:root>\n"),
              0);
    CHECK_STR(trace, "<1 root <2 v >2[x] <2 b <3 v >3[] >2 >1 ");
}

static void test_text(void)
{
    /* References and CDATA decode, comments vanish, and whitespace stays as written. */
    CHECK_INT(scan("<v> a&amp;&#x42;&#67;<![CDATA[<c>&amp;]]><!--z-->&#233;&#x1F600; </v>"), 0);
    CHECK_STR(trace, "<1 v >1[ a&BC<c>&amp;\xc3\xa9\xf0\x9f\x98\x80 ] ");
    /* A written CR or CRLF reads as LF, in CDATA too; a CR reference stays. */
    CHECK_INT(scan("<v>a\r\nb\rc<![CDATA[\r\n]]>&#13;</v>"), 0);
    CHECK_STR(trace, "<1 v >1[a\nb\nc\n\r] ");
}

static void test_handler_rejections(void)
{
    CHECK_INT(scan("<root><no/></root>"), -1);
    CHECK_INT(scan("<v><b/></v>"), -1); /* a captured element holds only text */
}

static void test_malformed(void)
{
    static const char *const rejected[] = {
        "",
        " ",
        "<a/><b/>",
        "x<a/>",
        "<a/>x",
        "<a>",
        "<a></b>",
        "<!DOCTYPE a><a/>",
        "<a>&x;</a>",
        "<a>&#0;</a>",
        "<a>&#xD800;</a>",
        "<a>\xc0\xaf</a>",
        "<a>\x01</a>",
        "<a>]]></a>",
        "<a><![CDATA[x</a>",
        "<a><!-- x -- y --></a>",
        "<a/><?xml version=\"1.0\"?>",
        " <?xml version=\"1.0\"?><a/>",
        "<?xml version=\"1.1\"?><a/>",
        "<?xml encoding=\"UTF-8\"?><a/>",
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>",
        "<a><?pi?x?></a>",
        "<a><?:pi?></a>",
        "<a x=\"1\" x=\"2\"/>",
        "<a x=1/>",
        "<a x=\"1\"y=\"2\"/>",
        "<a x=\"<\"/>",
        "<a:b:c/>",
        "<a:/>",
        "<1a/>",
    };
    for (size_t i = 0; i < sizeof rejected / sizeof *rejected; i++)
        CHECK_ROW(rejected[i], scan(rejected[i]) == -1);
}

static void test_bounds(void)
{
    static char doc[XML_DOC_MAX + 2];
    size_t n = 0;
    for (unsigned i = 0; i < XML_DEPTH_MAX; i++)
        n += fmt(doc + n, sizeof doc - n, "<a>");
    for (unsigned i = 0; i < XML_DEPTH_MAX; i++)
        n += fmt(doc + n, sizeof doc - n, "</a>");
    CHECK_INT(scan(doc), 0);
    memmove(doc + 3, doc, n + 1);
    memcpy(doc, "<a>", 3);
    memcpy(doc + n + 3, "</a>", 5);
    CHECK_INT(scan(doc), -1); /* one level deeper */

    n = fmt(doc, sizeof doc, "<v>");
    memset(doc + n, 'x', XML_VALUE_MAX - 1);
    n += XML_VALUE_MAX - 1;
    fmt(doc + n, sizeof doc - n, "</v>");
    CHECK_INT(scan(doc), 0);
    memmove(doc + 4, doc + 3, strlen(doc + 3) + 1);
    CHECK_INT(scan(doc), -1); /* one byte past the captured text's room */

    n = fmt(doc, sizeof doc, "<a>");
    memset(doc + n, ' ', XML_DOC_MAX - n - 4);
    n = XML_DOC_MAX - 4;
    fmt(doc + n, sizeof doc - n, "</a>");
    CHECK_INT(xml_scan(doc, XML_DOC_MAX, &handler, NULL), 0);
    memmove(doc + 4, doc + 3, XML_DOC_MAX - 3 + 1);
    CHECK_INT(xml_scan(doc, XML_DOC_MAX + 1, &handler, NULL), -1);
}

int main(void)
{
    test_events();
    test_text();
    test_handler_rejections();
    test_malformed();
    test_bounds();
    return 0;
}

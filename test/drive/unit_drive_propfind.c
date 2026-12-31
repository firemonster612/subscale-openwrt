/* Check property request grammar and the parser's streaming bounds. */
#include "../support/check.h"
#include "base/lit.h"
#include "drive/drive_prop_xml.h"
#include <string.h>

static struct drive_prop_xml parsed;

static int parse(enum drive_prop_kind kind, const char *body, size_t len)
{
    CHECK(!drive_prop_xml_begin(&parsed, kind));
    int rc = 0;
    for (size_t at = 0; !rc && at < len; at += 17) {
        size_t n = len - at;
        rc = drive_xml_in_feed(&parsed.input, body + at, n < 17 ? n : 17);
    }
    if (!rc)
        rc = drive_prop_xml_finish(&parsed);
    drive_xml_in_close(&parsed.input);
    return rc;
}

static void grammar(void)
{
    CHECK(!parse(DRIVE_PROP_NAMED, LIT("")));
    CHECK(parsed.kind == DRIVE_PROP_ALL && !parsed.count);
    CHECK(!parse(DRIVE_PROP_NAMED,
                 LIT("<p:propfind xmlns:p='DAV:'><p:allprop/>"
                     "<p:include>ignored<x xmlns='urn:&amp;'/><p:displayname/>"
                     "</p:include></p:propfind>")));
    CHECK(parsed.kind == DRIVE_PROP_ALL && parsed.count == 2);
    CHECK(!strcmp(parsed.text + parsed.names[0].space, "urn:&"));
    CHECK(!strcmp(parsed.text + parsed.names[0].local, "x"));
    CHECK(!strcmp(parsed.text + parsed.names[1].space, "DAV:"));

    const char *const bad[] = {
        "  ",
        "<propfind><propname/></propfind>",
        "<propfind xmlns='DAV:'/>",
        "<propfind xmlns='DAV:'><prop/></propfind>",
        "<propfind xmlns='DAV:'><include><x/></include></propfind>",
        "<propfind xmlns='DAV:'><propname/><allprop/></propfind>",
        "<propfind xmlns='DAV:'><prop><x> </x></prop></propfind>",
        "<propfind xmlns='DAV:'><prop><x><y/></x></prop></propfind>",
        "<!DOCTYPE propfind><propfind xmlns='DAV:'><allprop/></propfind>",
        "<propfind xmlns='DAV:'><propname/></propfind><other/>",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK_ROW(bad[i], parse(DRIVE_PROP_NAMED, bad[i], strlen(bad[i])));
}

static void bounds(void)
{
    static char body[DRIVE_XML_BODY_MAX + 1];
    const char head[] = "<propfind xmlns='DAV:'><allprop/>";
    const char tail[] = "</propfind>";
    memset(body, ' ', sizeof body);
    memcpy(body, head, sizeof head - 1);
    memcpy(body + DRIVE_XML_BODY_MAX - (sizeof tail - 1), tail, sizeof tail - 1);
    CHECK(!parse(DRIVE_PROP_NAMED, body, DRIVE_XML_BODY_MAX));
    CHECK(parse(DRIVE_PROP_NAMED, body, sizeof body));

    const char prop[] = "<propfind xmlns='DAV:'><prop>";
    const char end[] = "</prop></propfind>";
    memcpy(body, prop, sizeof prop - 1);
    char *p = body + sizeof prop - 1;
    for (unsigned i = 0; i <= DRIVE_PROP_COUNT_MAX; i++, p += 4)
        memcpy(p, "<x/>", 4);
    memcpy(p, end, sizeof end);
    CHECK(parse(DRIVE_PROP_NAMED, body, strlen(body)));
    memcpy(p - 4, end, sizeof end);
    CHECK(!parse(DRIVE_PROP_NAMED, body, strlen(body)));
    CHECK(parsed.count == DRIVE_PROP_COUNT_MAX);

    for (unsigned depth = DRIVE_XML_DEPTH_MAX; depth <= DRIVE_XML_DEPTH_MAX + 1; depth++) {
        memcpy(body, head, sizeof head - 1);
        p = body + sizeof head - 1;
        for (unsigned i = 1; i < depth; i++, p += 3)
            memcpy(p, "<x>", 3);
        for (unsigned i = 1; i < depth; i++, p += 4)
            memcpy(p, "</x>", 4);
        memcpy(p, tail, sizeof tail);
        CHECK((parse(DRIVE_PROP_NAMED, body, strlen(body)) == 0) == (depth == DRIVE_XML_DEPTH_MAX));
    }
}

static void patch(void)
{
    CHECK(!parse(DRIVE_PROP_PATCH,
                 LIT("<propertyupdate xmlns='DAV:'><set><prop><x><y>text</y>"
                     "</x></prop></set><remove><prop><getetag/><!-- x --></prop>"
                     "</remove></propertyupdate>")));
    CHECK(parsed.count == 2 && !strcmp(parsed.text + parsed.names[1].local, "getetag"));
    CHECK(parse(DRIVE_PROP_PATCH,
                LIT("<propertyupdate xmlns='DAV:'><remove><prop><x> </x>"
                    "</prop></remove></propertyupdate>")));
    CHECK(parse(DRIVE_PROP_PATCH,
                LIT("<propertyupdate xmlns='DAV:'><set><prop/></set>"
                    "</propertyupdate>")));
}

int main(void)
{
    grammar();
    bounds();
    patch();
    return 0;
}

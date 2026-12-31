/* UPnP XML from any device on the LAN: xml_scan on any NUL-terminated document of at most
 * 24 bytes, with a handler that captures, skips or rejects each element at random. 24 bytes
 * hold a declaration or comment with a root element, nested elements with attributes, or
 * character references, so each scanner path runs. The IGD handlers are proved for every
 * event sequence in tools/cbmc/igd.c.
 * cbmc-sources: src/proto/xml.c src/base/parse.c src/base/hex.c src/base/utf8.c
 * cbmc-flags: --unwind 18
 */
#include "proto/xml.h"
#include "../cbmc.h"
#include <string.h>

enum {
    MAX = 24
};

static const char *doc;
static size_t doc_len;

static int start(void *ctx, unsigned depth, const char *name, size_t len)
{
    (void)ctx;
    __CPROVER_assert(depth >= 1 && depth <= XML_DEPTH_MAX, "depth is bounded");
    __CPROVER_assert(CBMC_WITHIN(name, len, doc, doc_len), "a name borrows the document");
    int field = nondet_int();
    __CPROVER_assume(field >= -1);
    return field;
}
static int end(void *ctx, unsigned depth, int field, const char *text, size_t len)
{
    (void)ctx;
    __CPROVER_assert(depth >= 1 && depth <= XML_DEPTH_MAX, "depth is bounded");
    if (field)
        __CPROVER_assert(len < XML_VALUE_MAX && strlen(text) == len,
                         "captured text is NUL-terminated");
    return nondet_bool() ? -1 : 0;
}

void harness(void)
{
    doc = cbmc_string(MAX, &doc_len);
    static const struct xml_handler h = {start, end};
    xml_scan(doc, doc_len, &h, NULL);
}

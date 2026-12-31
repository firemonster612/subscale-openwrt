/* xml_scan's element events, encoded as harness/oracle/fuzz_xml.go encodes encoding/xml's
 * tokens. A captured element may not contain elements, so a first pass finds the elements
 * without children and a second captures their text. */
#include "base/bytes.h"
#include "probe.h"
#include "proto/xml.h"
#include <stdbool.h>
#include <string.h>

enum {
    ELEMENTS_MAX = 2048 /* more than a generated document holds */
};

struct events {
    bool parent[ELEMENTS_MAX]; /* by start order: the element contains an element */
    unsigned open[XML_DEPTH_MAX], count;
    bool capture;
    uint8_t out[XML_DOC_MAX * 2];
    size_t used;
};

static void put_text(struct events *e, const char *s, size_t n)
{
    put_be16(e->out + e->used, (uint16_t)n);
    memcpy(e->out + e->used + 2, s, n);
    e->used += 2 + n;
}

static int start(void *ctx, unsigned depth, const char *name, size_t len)
{
    struct events *e = ctx;
    if (e->count == ELEMENTS_MAX || e->used + len + 8 > sizeof e->out)
        return -1;
    unsigned index = e->count++;
    if (depth > 1)
        e->parent[e->open[depth - 2]] = true;
    e->open[depth - 1] = index;
    e->out[e->used++] = 'S';
    e->out[e->used++] = (uint8_t)depth;
    put_text(e, name, len);
    return e->capture && !e->parent[index];
}

static int end(void *ctx, unsigned depth, int field, const char *text, size_t len)
{
    struct events *e = ctx;
    (void)depth;
    if (e->used + len + 3 > sizeof e->out)
        return -1;
    e->out[e->used++] = 'E';
    if (field)
        put_text(e, text, len);
    return 0;
}

void probe_xml_scan(const struct probe_req *r)
{
    static char doc[XML_DOC_MAX + 1];
    static struct events e;
    static const struct xml_handler handler = {start, end};
    size_t n;
    const uint8_t *b = probe_field(r, "hex", &n);
    if (!b || n > XML_DOC_MAX) {
        probe_err("invalid");
        return;
    }
    memcpy(doc, b, n);
    doc[n] = 0;
    memset(&e, 0, sizeof e);
    int rc = xml_scan(doc, n, &handler, &e);
    if (!rc) {
        e.count = 0;
        e.used = 1;
        e.capture = true;
        rc = xml_scan(doc, n, &handler, &e);
    }
    if (rc) {
        probe_hex((const uint8_t[]){0}, 1);
        return;
    }
    e.out[0] = 1;
    probe_hex(e.out, e.used);
}

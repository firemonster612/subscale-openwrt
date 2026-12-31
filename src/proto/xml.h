/* A bounded, complete-document XML scanner for input from unauthenticated peers: no DTDs or
 * custom entities, at most XML_DOC_MAX bytes and XML_DEPTH_MAX levels, and one root. */
#ifndef SUBSCALE_XML_H
#define SUBSCALE_XML_H
#include <stddef.h>
enum {
    XML_DOC_MAX = 16384,
    XML_DEPTH_MAX = 32,
    XML_VALUE_MAX = 384 /* a captured element's text, with its NUL */
};
/* The element events of one document, in order. start sees each element's local name
 * at its depth (the root is 1) and returns a positive field number to capture the
 * element's text, 0 to skip it, or -1 to reject the document; a captured element may not
 * contain elements. end sees each close, with that field and, for a captured element, its
 * NUL-terminated text as Go's encoding/xml reads it, surrounding whitespace kept; it returns
 * 0, or -1 to reject. */
struct xml_handler {
    int (*start)(void *ctx, unsigned depth, const char *name, size_t len);
    int (*end)(void *ctx, unsigned depth, int field, const char *text, size_t len);
};
/* Validate doc, which must be NUL-terminated at doc[n], and report its elements to h.
 * Returns 0, or -1 for malformed XML or a rejection by h. */
int xml_scan(const char *doc, size_t n, const struct xml_handler *h, void *ctx);
#endif

/* Bounded Expat input shared by the Taildrive XML grammars. */
#ifndef SUBSCALE_DRIVE_XML_IN_H
#define SUBSCALE_DRIVE_XML_IN_H
#include <stddef.h>

enum {
    DRIVE_XML_BODY_MAX = 64 * 1024,
    DRIVE_XML_DEPTH_MAX = 16,
    DRIVE_XML_NS_SEP = '\x1f',
};

struct drive_xml_in {
    struct XML_ParserStruct *parser;
    size_t bytes;
};

/* Callbacks receive the input pointer, which may be the first member of grammar state.
 * A grammar can install a raw handler with XML_SetDefaultHandlerExpand and use
 * XML_DefaultCurrent from its element and character callbacks to capture raw XML. */
struct drive_xml_handlers {
    void (*start)(void *ctx, const char *name, const char **attributes);
    void (*end)(void *ctx, const char *name);
    void (*chars)(void *ctx, const char *data, int len);
    void (*cdata)(void *ctx);
};

int drive_xml_in_begin(struct drive_xml_in *p, const struct drive_xml_handlers *handlers);
int drive_xml_in_feed(struct drive_xml_in *p, const void *data, size_t len);
int drive_xml_in_finish(struct drive_xml_in *p);
void drive_xml_in_reject(struct drive_xml_in *p);
void drive_xml_in_close(struct drive_xml_in *p);
#endif

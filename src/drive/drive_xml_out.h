/* Write a DAV XML document using the worker's HTTP scratch. */
#ifndef SUBSCALE_DRIVE_XML_OUT_H
#define SUBSCALE_DRIVE_XML_OUT_H
#include "base/byte_sink.h"
#include <stddef.h>

struct drive_request;
struct http1_header;

struct drive_xml_head {
    unsigned status;
    const char *root, *content_type, *declaration_suffix;
    const struct http1_header *extra;
};

struct drive_xml_out {
    struct drive_request *request;
    byte_sink_fn *sink;
    void *sink_ctx;
    const struct drive_xml_head *head;
    size_t used;
    int error, streaming;
};

/* The head and its strings must stay live through finish. */
void drive_xml_out_begin(struct drive_xml_out *out, const struct drive_xml_head *head);
void drive_xml_out_write(struct drive_xml_out *out, const char *text, size_t len);
void drive_xml_out_escape(struct drive_xml_out *out, const char *s);
int drive_xml_out_finish(struct drive_xml_out *out);
#endif

/* Read a virtual collection's PROPFIND request and generate its multistatus XML. */
#ifndef SUBSCALE_DRIVE_COLLECTION_H
#define SUBSCALE_DRIVE_COLLECTION_H
#include "base/byte_sink.h"
#include <time.h>

enum {
    DRIVE_COLLECTION_LIMIT = 4
};
struct drive_collection;
enum drive_collection_op {
    DRIVE_COLLECTION_FIND,
    DRIVE_COLLECTION_PATCH,
};

/* One bounded XML parser and property list. The sink accepts one record at a time. */
struct drive_collection *drive_collection_open(byte_sink_fn *write, void *ctx,
                                               enum drive_collection_op op);
void drive_collection_close(struct drive_collection *c);
int drive_collection_body(struct drive_collection *c, const void *data, size_t len);
int drive_collection_ready(struct drive_collection *c);
/* Write a collection entry. An empty path denotes the root. */
int drive_collection_entry(struct drive_collection *c, const char *path, time_t now);
int drive_collection_finish(struct drive_collection *c);

/* Byte ranges of the root tags and one response in a PROPFIND document. */
struct drive_propfind_item {
    size_t head, start, end, tail;
};
int drive_propfind_key(char *out, size_t cap, const char *path);
/* Returns 1 on a matching response, 0 if absent, or -1 for invalid XML. */
int drive_propfind_item(struct drive_propfind_item *item, const char *doc, size_t len,
                        const char *key);
#endif

/* Parse bounded DAV property requests and retain their ordered qualified names. */
#ifndef SUBSCALE_DRIVE_PROP_XML_H
#define SUBSCALE_DRIVE_PROP_XML_H
#include "drive/drive_xml_in.h"
#include <stdint.h>

enum {
    DRIVE_PROP_COUNT_MAX = 64,
    DRIVE_PROP_NAMES_CAP = 8 * 1024,
};

enum drive_prop_kind {
    DRIVE_PROP_ALL = 1,
    DRIVE_PROP_NAMES = 2,
    DRIVE_PROP_NAMED = 4,
    DRIVE_PROP_PATCH = 8,
};

struct drive_prop_name {
    uint16_t space, local;
};

struct drive_prop_xml {
    struct drive_xml_in input;
    unsigned depth, seen, group, count, names_used, operation_start;
    enum drive_prop_kind kind;
    int remove;
    struct drive_prop_name names[DRIVE_PROP_COUNT_MAX];
    char text[DRIVE_PROP_NAMES_CAP];
};

static inline const char *drive_prop_space(const struct drive_prop_xml *p, unsigned i)
{
    return p->text + p->names[i].space;
}

static inline const char *drive_prop_local(const struct drive_prop_xml *p, unsigned i)
{
    return p->text + p->names[i].local;
}

/* Feed dechunked bytes into input, then finish. Names stay valid after closing input. */
int drive_prop_xml_begin(struct drive_prop_xml *p, enum drive_prop_kind kind);
int drive_prop_xml_finish(struct drive_prop_xml *p);
#endif

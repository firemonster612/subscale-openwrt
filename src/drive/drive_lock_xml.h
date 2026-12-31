/* Parse a WebDAV lockinfo body and retain the owner's original XML. */
#ifndef SUBSCALE_DRIVE_LOCK_XML_H
#define SUBSCALE_DRIVE_LOCK_XML_H
#include "drive/drive_lock.h"
#include "drive/drive_xml_in.h"

struct drive_lock_xml {
    struct drive_xml_in input;
    struct drive_lock_details details;
    unsigned depth, group, seen, owner_used;
};

int drive_lock_xml_begin(struct drive_lock_xml *p);
/* Returns 1 for a refresh request and writes a DAV status on malformed input. */
int drive_lock_xml_finish(struct drive_lock_xml *p, unsigned *status);
#endif

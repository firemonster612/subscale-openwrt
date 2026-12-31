/* Write the WebDAV fork's multistatus XML into a bounded HTTP stream. */
#ifndef SUBSCALE_DRIVE_MULTISTATUS_H
#define SUBSCALE_DRIVE_MULTISTATUS_H
#include "drive/drive_xml_out.h"

struct drive_multistatus {
    struct drive_xml_out xml;
    int propstat;
};

void drive_multistatus_response(struct drive_multistatus *out, const char *path, int collection);
void drive_multistatus_prop_open(struct drive_multistatus *out, const char *space,
                                 const char *local);
void drive_multistatus_prop_close(struct drive_multistatus *out, const char *space,
                                  const char *local);
void drive_multistatus_propstat_begin(struct drive_multistatus *out);
void drive_multistatus_propstat_end(struct drive_multistatus *out, unsigned status,
                                    const char *error);
int drive_multistatus_finish(struct drive_multistatus *out);
#endif

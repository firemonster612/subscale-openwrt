/* Bounded index of outgoing files in a Taildrop POST manifest. */
#ifndef SUBSCALE_LOCALAPI_FILE_MANIFEST_H
#define SUBSCALE_LOCALAPI_FILE_MANIFEST_H
#include "localapi/localapi_file_progress.h"
#include "proto/json.h"
#include "taildrop/taildrop.h"
#include <stddef.h>
#include <stdint.h>

enum {
    /* About 1,000 entries with 180-byte names; touched only as far as a manifest fills it. */
    FILE_MANIFEST_BYTES = 256 * 1024,
    FILE_MANIFEST_NAME = 3 * TAILDROP_NAME_MAX + 1,
    FILE_MANIFEST_ERROR = 256,
    FILE_MANIFEST_ID = 256
};
struct file_manifest {
    struct json_parser json;
    size_t used, taken;
    struct localapi_file_status status;
    uint8_t seen, done, array, key;
    char name[FILE_MANIFEST_NAME], id[FILE_MANIFEST_ID], peer[FILE_MANIFEST_ID];
    char token[FILE_MANIFEST_NAME];
    char error[FILE_MANIFEST_ERROR];
    uint8_t entries[FILE_MANIFEST_BYTES];
};
void localapi_file_manifest_init(struct file_manifest *m);
/* Decode the first JSON value. Further bytes belong to the part but do not affect the manifest. */
void localapi_file_manifest_feed(struct file_manifest *m, const uint8_t *data, size_t len);
const char *localapi_file_manifest_error(struct file_manifest *m);
/* The last entry with this name, or the zero-value OutgoingFile for an unlisted part. */
void localapi_file_manifest_find(const struct file_manifest *m, const char *name,
                                 struct localapi_outgoing_file *file);
/* The next entry not yet taken, once each. */
int localapi_file_manifest_take(struct file_manifest *m, struct localapi_outgoing_file *file);
#endif

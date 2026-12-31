/* Streaming multipart decoding for a single Taildrop POST. */
#ifndef SUBSCALE_LOCALAPI_FILE_POST_H
#define SUBSCALE_LOCALAPI_FILE_POST_H
#include "localapi/localapi_file_manifest.h"
#include "localapi/localapi_internal.h"
#include <stdint.h>

enum {
    FILE_POST_BOUNDARY_MAX = 250,
    FILE_POST_LINE = 4096,
    FILE_POST_ERROR = 512
};
enum file_post_event {
    FILE_POST_WAIT,
    FILE_POST_MANIFEST,
    FILE_POST_FILE,
    FILE_POST_DATA,
    FILE_POST_FILE_END,
    FILE_POST_DONE,
    FILE_POST_INVALID,
    FILE_POST_BROKEN
};
struct file_post {
    struct file_manifest manifest;
    size_t start, end, marker_len, header_used, mime_bytes, mime_count;
    uint8_t state, eof, lf, first, body_started, quoted_printable, seen_headers, json_type;
    uint8_t manifest_ready;
    char marker[FILE_POST_BOUNDARY_MAX + 5];
    char header[FILE_POST_LINE];
    char filename[FILE_MANIFEST_NAME];
    char error[FILE_POST_ERROR];
    uint8_t raw[FILE_POST_LINE + LOCALAPI_RECEIVE_BATCH];
};
void localapi_file_post_init(struct file_post *p, const char *boundary);
int localapi_file_post_feed(struct file_post *p, const uint8_t *data, size_t len);
/* MANIFEST reports the decoded index. FILE leaves the MIME basename in filename.
 * DATA fills out up to LOCALAPI_RECEIVE_BATCH. INVALID carries a LocalAPI 400 error.
 * BROKEN is a failure reading the file body while its peer upload is in flight. */
enum file_post_event localapi_file_post_next(struct file_post *p, uint8_t *out, size_t *len);
#endif

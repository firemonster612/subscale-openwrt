/* Internal bounded directory and ServeContent operations for Path handlers. */
#ifndef SUBSCALE_SERVE_FILE_INTERNAL_H
#define SUBSCALE_SERVE_FILE_INTERNAL_H
#include "serve/serve_http_internal.h"
#include <sys/stat.h>
/* How serve_file_directory sends a listing: rendered whole in the scratch's line
 * (c->file.left bytes), or streamed in pieces from serve_file_dir_next. */
enum serve_dir_listing {
    SERVE_DIR_FAILED = -1,
    SERVE_DIR_WHOLE,
    SERVE_DIR_STREAMED
};
enum serve_dir_listing serve_file_directory(struct serve_http_conn *c,
                                            struct serve_scratch *scratch);
/* The next unframed piece of a listing in c->head. */
enum serve_piece serve_file_dir_next(struct serve_http_conn *c);
/* Whether a directory entry is a directory, without following symlinks: 1 or 0, or -1
 * with errno (ENOENT when it vanished). A DT_UNKNOWN type is resolved with fstatat. */
int serve_file_entry_is_dir(int dir, const char *name, unsigned type);
int serve_file_content(struct serve_http_conn *c, const struct serve_http_request *r,
                       const struct stat *st, const char *name, struct serve_scratch *scratch);
#endif

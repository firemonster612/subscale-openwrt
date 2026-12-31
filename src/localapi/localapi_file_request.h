/* Resolve a file-put request and keep the parsed multipart boundary until dispatch. */
#ifndef SUBSCALE_LOCALAPI_FILE_REQUEST_H
#define SUBSCALE_LOCALAPI_FILE_REQUEST_H
#include "localapi/localapi_file_post.h"
#include "localapi/localapi_internal.h"
#include <stddef.h>
#include <stdint.h>

struct file_put;
struct netaddr;
struct file_put_request {
    struct file_put *transfer;
    const char *content_error;
    char boundary[FILE_POST_BOUNDARY_MAX + 1];
    uint8_t content_seen;
};
LOCALAPI_STATE(file_put_request, struct file_put_request);

/* Counts the request. On success returns the filename (PUT) or the multipart boundary (POST). */
const char *localapi_file_put_target(struct localapi_req *r, struct netaddr *address);
/* Construct the reference's PeerAPI request-target from a manifest name. */
int localapi_file_put_path(char *path, size_t cap, const char *name);
#endif

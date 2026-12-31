/* Plan HTTP file responses and infer Go-compatible media types. */
#ifndef SUBSCALE_HTTPFILE_H
#define SUBSCALE_HTTPFILE_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum {
    HTTPFILE_TYPE_MAX = 128,
    HTTPFILE_MAX_RANGES = 16,
    HTTPFILE_BOUNDARY_LEN = 60,
    HTTPFILE_MULTIPART_TYPE_MAX = sizeof "multipart/byteranges; boundary=" + HTTPFILE_BOUNDARY_LEN
};
/* Empty strings stand for absent headers. */
struct httpfile_request {
    const char *method, *range, *modified, *unmodified, *ifrange, *ifmatch, *ifnone;
    const char *etag; /* Optional current entity tag. */
};
struct httpfile_range {
    int64_t start, length;
};
struct httpfile_ranges {
    struct httpfile_range parts[HTTPFILE_MAX_RANGES];
    int64_t size;
    unsigned count;
};
struct httpfile_plan {
    struct httpfile_ranges ranges;
    uint64_t length;        /* Content-Length unless multipart; see httpfile_body_start */
    const char *error_body; /* NULL for a regular file response */
    unsigned status;
    char content_range[80]; /* empty when omitted */
};
int httpfile_not_modified(const struct httpfile_request *r, int64_t modified);
struct httpfile_plan httpfile_plan(const struct httpfile_request *r, int64_t size,
                                   int64_t modified);
/* Writes into caller-owned storage only when the type comes from a host MIME database. */
/* Returns NULL if sniffing the file fails. */
const char *httpfile_type(const char *name, int fd, char result[HTTPFILE_TYPE_MAX]);
/* A file response's body: one range of the file, or a multipart/byteranges body for several.
 * The cursor survives short writes. */
struct httpfile_body {
    struct httpfile_ranges ranges;
    int64_t left; /* bytes of the current part still to read */
    unsigned next;
    uint8_t multipart;
    char boundary[HTTPFILE_BOUNDARY_LEN + 1], type[HTTPFILE_TYPE_MAX];
};
/* Starts the body of a 200 or 206 plan and returns its Content-Length. For several ranges the
 * body is multipart and *type becomes multipart_type, which holds that body's Content-Type. */
uint64_t httpfile_body_start(struct httpfile_body *b, const struct httpfile_plan *plan,
                             const char **type, char multipart_type[HTTPFILE_MULTIPART_TYPE_MAX]);
/* Same body framing for a caller-supplied reader, such as embedded assets. */
typedef ssize_t httpfile_read_fn(void *ctx, char *out, size_t cap, int64_t offset);
ssize_t httpfile_body_read(struct httpfile_body *b, httpfile_read_fn *read, void *ctx, char *out,
                           size_t cap);
/* Produce up to cap bytes into out with pread, leaving the file offset alone. cap must fit a
 * whole part header. Returns 0 at the end or -1 if the file is unreadable, truncated, or a
 * header does not fit. */
ssize_t httpfile_body_next(struct httpfile_body *b, int fd, char *out, size_t cap);
#endif

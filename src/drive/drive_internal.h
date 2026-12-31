/* Files, request state and bounded storage owned by a Taildrive worker. */
#ifndef SUBSCALE_DRIVE_INTERNAL_H
#define SUBSCALE_DRIVE_INTERNAL_H

#include "drive/drive_lock_xml.h"
#include "drive/drive_prop_xml.h"
#include "proto/http1.h"
#include <linux/limits.h>
#include <stddef.h>
#include <stdint.h>

enum {
    DRIVE_WORKERS = 4,
    DRIVE_CONNECTIONS = 64,
    /* Matches PeerAPI's idle timeout: an idle connection or a stalled read or write ends. */
    DRIVE_IDLE_MS = 10000,
    DRIVE_COPY_DEPTH = 1000,
    DRIVE_DELETE_DEPTH = 1000,
    DRIVE_TOKEN_BYTES = 32,
    DRIVE_TOKEN_LEN = 2 * DRIVE_TOKEN_BYTES,
    DRIVE_HEAD_MAX = 16 * 1024,
    DRIVE_PATH_MAX = PATH_MAX,
    DRIVE_DISK_CAP = PATH_MAX,
    DRIVE_IO_CAP = 8192,
    DRIVE_ETAG_CAP = sizeof "\"-0123456789abcdef0123456789abcdef\"",
    DRIVE_NAME_CAP = NAME_MAX + 1,
    DRIVE_DIRENTS_CAP = 1024,
};
#define DRIVE_STREAM_LENGTH UINT64_MAX

struct stat;

enum drive_header {
    DRIVE_METHOD,
    DRIVE_TARGET,
    DRIVE_HOST,
    DRIVE_CONNECTION,
    DRIVE_EXPECT,
    DRIVE_DESTINATION,
    DRIVE_DEPTH,
    DRIVE_OVERWRITE,
    DRIVE_IF,
    DRIVE_TIMEOUT,
    DRIVE_LOCK_TOKEN,
    DRIVE_RANGE,
    DRIVE_IF_MATCH,
    DRIVE_IF_NONE_MATCH,
    DRIVE_IF_RANGE,
    DRIVE_IF_MODIFIED,
    DRIVE_IF_UNMODIFIED,
    DRIVE_PROXY,
    DRIVE_HEADER_COUNT
};

struct drive_shares {
    const char *token;
    char *const *pairs;
    int count;
};

struct drive_remove_level {
    int fd, error;
    uint16_t name_at;
    uint8_t removed;
};

struct drive_copy_level {
    int src, dst;
};

struct drive_walk {
    struct drive_remove_level remove[DRIVE_DELETE_DEPTH];
    struct drive_copy_level copy[DRIVE_COPY_DEPTH];
    char names[DRIVE_DISK_CAP];
};

struct drive_find_work {
    struct drive_prop_xml props;
    /* Each new level adds at least a slash and one byte to the disk path. */
    int64_t offsets[DRIVE_DISK_CAP / 2];
};

union drive_request_work {
    struct drive_walk walk;
    struct drive_find_work find;
    struct drive_lock_xml lock;
};

enum drive_body_sink {
    DRIVE_BODY_DISCARD,
    DRIVE_BODY_FILE,
    DRIVE_BODY_PROPERTIES,
    DRIVE_BODY_LOCK,
};

/* A cursor over an If header's lists. For the current list, in_share says whether its resource
 * is in the share, and resource is that path: a tag's clean path, or for an untagged header the
 * request's own, which may be NULL. */
struct drive_if {
    const char *at, *resource, *untagged, *token_at;
    int tagged, lists, in_share;
    char path[DRIVE_PATH_MAX + 1];
};

struct drive_request {
    struct http1 parser;
    const struct drive_shares *shares;
    union drive_request_work *work;
    /* DRIVE_IO_CAP bytes of file and dirent scratch, borrowed from the header line once the
     * head is parsed. */
    char *scratch;
    const char *root, *relative;
    size_t head_used;
    uint16_t headers[DRIVE_HEADER_COUNT];
    unsigned status, share;
    int fd, put_fd;
    int close, routed, fixed_body, early;
    enum drive_body_sink sink;
    struct drive_temp_lock *temp_locks[2];
    struct drive_lock *held_locks[2];
    /* Per-worker so the If header's decoded tag path stays off the 32 KiB worker stack. */
    struct drive_if if_cursor;
    char path[DRIVE_PATH_MAX + 1];
    char destination[DRIVE_PATH_MAX + 1];
    char disk[DRIVE_DISK_CAP], dest_disk[DRIVE_DISK_CAP];
    char head[DRIVE_HEAD_MAX];
};

struct drive_worker {
    struct drive_request request;
    union drive_request_work work;
    uint8_t receive[DRIVE_IO_CAP];
    _Alignas(uint64_t) char line[DRIVE_HEAD_MAX];
};

_Static_assert(DRIVE_HEAD_MAX >= DRIVE_IO_CAP + DRIVE_DIRENTS_CAP + DRIVE_PATH_MAX + 1,
               "DAV listings use separate XML, directory and href buffers");

/* Serve until the listener fails. A connection idle for idle_ms closes, and a worker's read or
 * write that makes no progress for idle_ms fails. */
int drive_server(int listen_fd, const struct drive_shares *shares, int idle_ms);
/* Return 1 to poll again once any buffered requests have been served. */
int drive_connection(struct drive_worker *worker, int fd, const struct drive_shares *shares);
unsigned drive_route(struct drive_request *r);
/* Try exact spelling, then resolve NFC-equivalent components in the filesystem. */
void drive_resolve_path(int dir, char *path, size_t prefix, size_t cap);
size_t drive_root_length(const char *root);
const char *drive_proxy_share(const struct drive_request *r);
void drive_resolve_disk(const char *root, const char *relative, char disk[DRIVE_DISK_CAP]);
unsigned drive_destination(struct drive_request *r);
unsigned drive_resource_path(char out[DRIVE_PATH_MAX + 1], const char *raw, size_t len);
unsigned drive_clean_resource_path(char path[DRIVE_PATH_MAX + 1]);
const char *drive_header(const struct drive_request *r, enum drive_header h);
int drive_send(struct drive_request *r, const void *data, size_t len);
int drive_reply(struct drive_request *r, unsigned status, const struct http1_header *headers,
                size_t n, uint64_t length);
int drive_text(struct drive_request *r, unsigned status, const char *body);
int drive_dav_status(struct drive_request *r, unsigned status);
int drive_file_response(struct drive_request *r);
int drive_put_response(struct drive_request *r);
void drive_etag(char out[DRIVE_ETAG_CAP], const struct stat *st);
typedef int drive_visit(void *ctx, const char *href, const char *name, int fd,
                        const struct stat *st);
int drive_walk_find(struct drive_request *r, int depth, drive_visit *visit, void *ctx);
unsigned drive_prop_prepare(struct drive_request *r, enum drive_prop_kind kind);
int drive_prop_response(struct drive_request *r);
unsigned drive_lock_prepare(struct drive_request *r);
int drive_lock_response(struct drive_request *r);
int drive_unlock_response(struct drive_request *r);
unsigned drive_delete(struct drive_request *r);
unsigned drive_mkcol(struct drive_request *r);
unsigned drive_copy_move(struct drive_request *r);
void drive_if_start(struct drive_if *it, const char *header, const char *untagged);
/* Advance to the next list: 1 for a list, 0 at the end, -1 if the header is malformed. */
int drive_if_next(struct drive_if *it);
int drive_if_next_token(struct drive_if *it, uint64_t *token);
int drive_if_refresh_token(struct drive_if *it, const char *header, uint64_t *token);

#endif

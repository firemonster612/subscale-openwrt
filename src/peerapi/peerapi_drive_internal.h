/* Bounded queues and I/O state for the two sides of a PeerAPI drive request. */
#ifndef SUBSCALE_PEERAPI_DRIVE_INTERNAL_H
#define SUBSCALE_PEERAPI_DRIVE_INTERNAL_H
#include "drive/drive_collection.h"
#include "peerapi/peerapi_internal.h"
#include <stdint.h>
#include <time.h>

enum {
    DRIVE_PROXY_SLOTS = DRIVE_COLLECTION_LIMIT,
    DRIVE_PROXY_PEER_SLOTS = 2,
    DRIVE_PROXY_IO = 1024,
    /* After PEERAPI_IDLE_MS, a request body must average this many bytes per second. */
    DRIVE_PROXY_MIN_RATE = 1024,
    DRIVE_PROXY_QUEUE = DRIVE_PROXY_HEAD + DRIVE_PROXY_IO + 32,
};

enum drive_proxy_error {
    DRIVE_PROXY_OK,
    DRIVE_PROXY_BUSY,
    DRIVE_PROXY_BAD_REQUEST,
    DRIVE_PROXY_INVALID_PEER,
    DRIVE_PROXY_DISABLED,
    DRIVE_PROXY_FORBIDDEN,
    DRIVE_PROXY_BAD_GRANTS,
    DRIVE_PROXY_NO_PERMISSION,
    DRIVE_PROXY_NOT_FOUND,
    DRIVE_PROXY_READ_ONLY,
    DRIVE_PROXY_DESTINATION,
    DRIVE_PROXY_INVALID_DESTINATION,
    DRIVE_PROXY_NO_CHILD,
    DRIVE_PROXY_BAD_GATEWAY,
    DRIVE_PROXY_UNSUPPORTED_EXPECT,
    DRIVE_PROXY_HEADER_LIMIT,
    DRIVE_PROXY_LOCK_ROOT,
    DRIVE_PROXY_DAV_BAD_REQUEST,
    DRIVE_PROXY_DAV_NOT_FOUND,
    DRIVE_PROXY_DAV_METHOD,
    DRIVE_PROXY_DAV_FORBIDDEN,
    DRIVE_PROXY_DAV_PRECONDITION_FAILED,
    DRIVE_PROXY_DAV_BAD_GATEWAY,
    DRIVE_PROXY_DAV_CONFLICT,
    DRIVE_PROXY_DAV_OPTIONS,
    DRIVE_PROXY_DAV_CREATED,
    DRIVE_PROXY_DAV_UNSUPPORTED_TYPE,
};

struct drive_proxy_queue {
    size_t sent, used, body_at;
    char data[DRIVE_PROXY_QUEUE];
};

struct drive_cache_entry;
struct peerapi_drive {
    struct peerapi_conn *peer;
    struct node_public upstream;
    struct conn child;
    struct drive_collection *collection;
    struct drive_cache_entry *cache_entry;
    time_t collection_time;
    uint64_t upload_start, uploaded;
    unsigned peers_listed, next_peer;
    struct http1 response;
    struct drive_proxy_queue upload, download;
    uint8_t started, upload_done, response_done, response_started, response_header;
    uint8_t interim, chunked_response, connected, upload_failed;
    uint8_t rewrite, href_match, href_slash, href_lock;
    uint16_t cached_status;
};

struct drive_proxy_path {
    const char *child, *relative;
    unsigned skip;
};

struct peerapi_drive *peerapi_drive_reserve(struct peerapi_conn *c, const struct nm_node *peer);
const char *peerapi_drive_request_header(const struct peerapi_conn *c, const char *name);
enum drive_proxy_error peerapi_drive_local_route(struct peerapi_conn *c, const char *depth);
enum drive_proxy_error peerapi_drive_forward(struct peerapi_drive *d, const struct netaddr *addr,
                                             const char *host, const char *target,
                                             const struct drive_proxy_path *path);
enum drive_proxy_error peerapi_drive_collection_open(struct peerapi_drive *d);
int peerapi_drive_collection_add(struct drive_proxy_queue *q, const char *name);
int peerapi_drive_next_peer(struct peerapi_drive *d, char *path, size_t cap);
int peerapi_drive_href_prefix(char *out, size_t cap, const char *path);
size_t peerapi_drive_href_read_size(const struct peerapi_drive *d);
int peerapi_drive_href_body(struct peerapi_drive *d, const uint8_t *data, size_t len);
int peerapi_drive_href_finish(struct peerapi_drive *d);

int peerapi_drive_queue_push(struct drive_proxy_queue *q, const void *p, size_t n);
int peerapi_drive_queue_header(void *ctx, const char *name, const char *value);
enum drive_proxy_error peerapi_drive_collection(struct peerapi_drive *d, const char *share,
                                                const char *depth);
int peerapi_drive_collection_feed(struct peerapi_drive *d, int result);
void peerapi_drive_io_start(struct peerapi_drive *d);
int peerapi_drive_io_uploaded(struct peerapi_drive *d, int result);
enum drive_proxy_error peerapi_drive_cache_lookup(struct peerapi_conn *c, const char *path,
                                                  const char *depth);
void peerapi_drive_cache_begin(struct peerapi_drive *d, const char *path, const char *depth);
void peerapi_drive_cache_receive(struct peerapi_drive *d);
void peerapi_drive_cache_cancel(struct peerapi_drive *d);
#endif

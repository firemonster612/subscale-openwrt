/* Pull one checksum at a time from a PeerAPI partial-file response. */
#ifndef SUBSCALE_LOCALAPI_FILE_HASHES_H
#define SUBSCALE_LOCALAPI_FILE_HASHES_H
#include "proto/json.h"
#include <stdint.h>

struct conn;
struct http1;
enum {
    FILE_HASHES_BATCH = 1024
};
struct file_hashes {
    struct json_parser json;
    size_t used, consumed, size;
    uint8_t sum[32];
    uint8_t ended, yielded, key, algorithm;
    char token[64];
    uint8_t body[FILE_HASHES_BATCH];
};
void localapi_file_hashes_init(struct file_hashes *h, struct http1 *response);
/* 1 provides h->size and h->sum; 0 waits for readable; -1 ends negotiation. */
int localapi_file_hashes_next(struct file_hashes *h, struct http1 *response, struct conn *stream);
#endif

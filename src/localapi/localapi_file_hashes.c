/* Decode the reference's stream of SHA-256 block checksums with bounded lookahead.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "localapi/localapi_file_hashes.h"
#include "base/hex.h"
#include "base/lit.h"
#include "conn/conn.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "taildrop/taildrop.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>

enum {
    HASH_UNKNOWN,
    HASH_SUM,
    HASH_ALGORITHM,
    HASH_SIZE
};

static int checksum_token(void *ctx, enum json_tok t, const char *s, size_t n, int cut)
{
    struct file_hashes *h = ctx;
    if (h->json.depth != 1)
        return 0;
    if (t == JSON_KEY) {
        h->key = HASH_UNKNOWN;
        if (!cut && n == sizeof "checksum" - 1 && !strncasecmp(s, LIT("checksum")))
            h->key = HASH_SUM;
        else if (!cut && n == sizeof "algo" - 1 && !strncasecmp(s, LIT("algo")))
            h->key = HASH_ALGORITHM;
        else if (!cut && n == sizeof "size" - 1 && !strncasecmp(s, LIT("size")))
            h->key = HASH_SIZE;
        return 0;
    }
    if (t == JSON_NULL)
        return 0;
    switch (h->key) {
    case HASH_SUM:
        return t != JSON_STR || cut || n != 2 * sizeof h->sum || hex_decode(h->sum, s, n);
    case HASH_ALGORITHM:
        h->algorithm =
            t == JSON_STR && !cut && n == sizeof "sha256" - 1 && !memcmp(s, LIT("sha256"));
        return !h->algorithm;
    case HASH_SIZE: {
        uint64_t size;
        if (t != JSON_NUM || cut || json_parse_u64(s, n, &size) || size > TAILDROP_HASH_BLOCK)
            return -1;
        h->size = (size_t)size;
        return 0;
    }
    default:
        return 0;
    }
}
static void next_checksum(struct file_hashes *h)
{
    h->key = h->algorithm = 0;
    h->size = 0;
    memset(h->sum, 0, sizeof h->sum);
    json_init(&h->json, h->token, sizeof h->token, checksum_token, h);
}
static int hash_bytes(void *ctx, const uint8_t *data, size_t n)
{
    struct file_hashes *h = ctx;
    if (n > sizeof h->body - h->used)
        return -1;
    memcpy(h->body + h->used, data, n);
    h->used += n;
    return 0;
}
void localapi_file_hashes_init(struct file_hashes *h, struct http1 *response)
{
    h->used = h->consumed = h->ended = h->yielded = 0;
    next_checksum(h);
    http1_init(response, NULL, hash_bytes, h);
}
int localapi_file_hashes_next(struct file_hashes *h, struct http1 *response, struct conn *stream)
{
    if (h->yielded) {
        next_checksum(h);
        h->yielded = 0;
    }
    for (;;) {
        while (h->consumed < h->used) {
            int rc = json_feed(&h->json, h->body + h->consumed++, 1);
            if (rc == JSON_DONE) {
                if (!h->algorithm || !h->size)
                    return -1;
                h->yielded = 1;
                return 1;
            }
            if (rc < 0)
                return -1;
        }
        if (h->ended)
            return -1;
        uint8_t input[FILE_HASHES_BATCH];
        ssize_t n = conn_read(stream, input, sizeof input);
        if (n < 0 && errno == EAGAIN)
            return 0;
        h->used = h->consumed = 0;
        size_t used;
        int rc = n < 0 ? HTTP1_ERROR : http1_feed(response, input, (size_t)n, &used);
        h->ended = rc != HTTP1_MORE;
        if (response->status >= 200 && response->status != 200)
            return -1;
    }
}

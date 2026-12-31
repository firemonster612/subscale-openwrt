/* logtail's parts: the RAM ring (logtail_ring.c), the envelope and upload body
 * (logtail_body.c), the log ID file (logtail_id.c) and the HTTP POST (logtail_upload.c).
 * After logtail/logtail.go and logpolicy/logpolicy.go,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#ifndef SUBSCALE_LOGTAIL_INTERNAL_H
#define SUBSCALE_LOGTAIL_INTERNAL_H
#include "base/log.h"
#include "logtail/logtail.h"
#include <stddef.h>
#include <stdint.h>

enum {
    LOGTAIL_TEXT_MAX = LOGTAIL_DEBUG_TEXT_MAX + 1, /* newline included */
    LOGTAIL_METRICS_MAX = 1024,
    LOGTAIL_BATCH_MAX = 16 * 1024,
    LOGTAIL_BODY_MAX = LOGTAIL_ENTRY_MAX + 128, /* one large entry and a drop notice */
    LOGTAIL_ENTRY_PREFIX = 3,
    LOGTAIL_PACED_RING_SIZE = 128 * 1024,
    LOGTAIL_RING_SIZE = LOGTAIL_ENTRY_MAX + LOGTAIL_ENTRY_PREFIX,
    LOGTAIL_ENTRY_STORAGE_MAX = 4096 + LOGTAIL_ENTRY_PREFIX,
    LOGTAIL_COMPRESS_ABOVE = 256, /* smaller bodies are sent as they are */
    LOGTAIL_COMPRESS_SAVING = 64,
    LOGTAIL_PATH_MAX = 512
};
#define LOGTAIL_COLLECTION "tailnode.log.tailscale.io"

/* Entries oldest first, each behind a 3-byte length; the oldest go when a new one needs room. */
struct logtail_ring {
    size_t head, used;
    unsigned dropped; /* entries lost since the last body was built */
    uint8_t data[LOGTAIL_RING_SIZE];
};
/* Appends one entry, dropping the oldest until it fits. An entry larger than the
 * whole ring is dropped instead. Returns 0, or -1 when p was dropped. */
int logtail_ring_push(struct logtail_ring *r, const uint8_t *p, size_t n);
/* The oldest entry's length, or 0 when the ring is empty. */
size_t logtail_ring_peek(const struct logtail_ring *r);
/* Moves the oldest entry into out, which holds at least logtail_ring_peek bytes, or
 * discards it when out is NULL. Returns its length, or 0 when the ring is empty. */
size_t logtail_ring_pop(struct logtail_ring *r, uint8_t *out);

/* One text line's metadata, as the reference's appendMetadata writes it. */
struct logtail_meta {
    int64_t sec;
    uint32_t nsec, proc_id;
    uint64_t proc_seq;
    const char *metrics; /* clientmetrics delta, or "" */
};
/* appendText: {"logtail":{...},"metrics":..,"v":..,"text":..}\n for one line of at most
 * LOGTAIL_TEXT_MAX bytes. A "[v1] " or "[v2] " marker sets "v" and is removed. Returns the
 * length, or 0 when the line is longer or even the metadata and empty text do
 * not fit cap. Escaped text is cut at a whole character to fit. */
size_t logtail_entry(char *out, size_t cap, const struct logtail_meta *m, const char *line,
                     size_t n);
/* appendTextOrJSONLocked for logger.Logf.JSON's {"<type>":<json>}: the record's member after
 * the metadata, which carries no metrics. Returns the length, or 0 when it does not fit. */
size_t logtail_entry_record(char *out, size_t cap, const struct logtail_meta *m, unsigned level,
                            const char *type, logtail_json_fn *write);

struct logtail_body {
    size_t len, orig_len; /* orig_len: the JSON length when data is zstd, else 0 */
    uint8_t data[LOGTAIL_BODY_MAX];
};
/* drainPending's framing: "[", a drop notice when entries were lost, then the oldest
 * entries each followed by ",", closed with "]" in place of the last comma. Takes the
 * entries it writes out of the ring. b->len is 0 when there was nothing to send. */
void logtail_body_fill(struct logtail_body *b, struct logtail_ring *r);
/* Replaces a body over 256 bytes with its zstd frame (level 1, 64 KiB window) when that
 * saves more than 64 bytes. scratch holds the frame while it is built. */
void logtail_body_compress(struct logtail_body *b, uint8_t *scratch, size_t cap);

/* In-place encoding of a plain JSON body. Returns its resulting length. */
size_t logtail_compress(uint8_t *data, size_t len, uint8_t *scratch, size_t cap);

#define LOGTAIL_DEFAULT_HOST "log.tailscale.com"
struct logtail_url {
    uint16_t port;
    uint8_t secure;
    char host[256], authority[262], path[LOGTAIL_PATH_MAX];
    char unusable[96]; /* why uploads to a kept target fail, or "" */
};
/* Options.init's url.Parse of a log target, and Logger.url's
 * <target>/c/<collection>/<private ID>. Returns 0 when the reference keeps the target
 * (it has a host); uploads then go there, or fail for the reason in u->unusable when our
 * client cannot send to it (another scheme, user info, a query). Returns -1 with why
 * set to the reference's reason ("missing host" or a parse error) when it falls back to
 * the default log host. */
int logtail_url_parse(struct logtail_url *u, const char *target, const char *private_hex, char *why,
                      size_t cap);
/* The POST head: Host, Content-Length and, for zstd, Content-Encoding and
 * Orig-Content-Length; no User-Agent. Returns its length, or 0 when it does not fit. */
size_t logtail_upload_head(char *out, size_t cap, const struct logtail_url *u,
                           const struct logtail_body *b);
/* status is the HTTP status, or 0 when the exchange failed; error describes a failure as
 * Logger.upload does. retry_ms comes from Retry-After. */
typedef void logtail_done_fn(unsigned status, uint64_t retry_ms, const char *error);
/* One POST of b, which stays borrowed until done runs (outside I/O dispatch). Bounded
 * by the reference's 45 s upload timeout. b is first compressed (logtail_body_compress)
 * in the connection's idle TLS record buffer, so a retry sends the same bytes. Returns -1
 * when it cannot start. */
int logtail_upload_start(const struct logtail_url *u, struct logtail_body *b,
                         logtail_done_fn *done);

/* logpolicy.Config: the IDs saved in <logs dir>/tailscaled.log.conf. */
struct logtail_id {
    uint8_t private_id[32];
    char private_hex[65], public_hex[65];
};
/* LogsDir and Options.init: loads the file, or creates and saves new IDs when it is
 * missing or invalid. note gets the reference's early log text, or "". */
void logtail_id_load(struct logtail_id *id, char *note, size_t cap);
#endif

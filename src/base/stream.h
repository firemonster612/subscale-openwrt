/* Fixed-buffer byte copying with caller-owned readiness and descriptor lifetimes. */
#ifndef SUBSCALE_STREAM_H
#define SUBSCALE_STREAM_H
#include <stddef.h>
#include <stdint.h>
enum {
    STREAM_BUFFER_SIZE = 2048,
    STREAM_READ = 1,
    STREAM_WRITE = 2
};
struct stream_buffer {
    size_t used, sent;
    uint8_t data[STREAM_BUFFER_SIZE];
};
/* Bytes waiting for a nonblocking socket, in data's cap bytes of caller storage. */
struct stream_queue {
    uint8_t *data;
    size_t cap, len;
};
/* Appends n bytes behind those waiting. Returns 0, or -1 when they do not fit. */
int stream_queue_push(struct stream_queue *q, const uint8_t *p, size_t n);
/* Sends what fd takes now and keeps the rest. Returns 0, or -1 when fd failed. */
int stream_queue_flush(struct stream_queue *q, int fd);
/* STREAM_READ means source readable, STREAM_WRITE destination writable. Read only
 * with no buffered bytes. Returns 1 on drained EOF, 0 pending, -1 error. */
int stream_copy(struct stream_buffer *b, int source, int destination, uint32_t events);
#endif

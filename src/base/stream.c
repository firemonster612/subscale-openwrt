/* Share bounded output and byte relaying between LocalAPI, PeerAPI and the CLI. */
#include "base/stream.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* Nonblocking buffered output: 0 drained, 1 would block, -1 error.
 * sent is advanced only for bytes written. Works on sockets, pipes and files. */
static int flush(int fd, const void *data, size_t len, size_t *sent)
{
    while (*sent < len) {
        const uint8_t *bytes = data;
        ssize_t n = send(fd, bytes + *sent, len - *sent, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK)
            n = write(fd, bytes + *sent, len - *sent);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno == EAGAIN)
            return 1;
        if (n <= 0)
            return -1;
        *sent += (size_t)n;
    }
    return 0;
}

int stream_queue_push(struct stream_queue *q, const uint8_t *p, size_t n)
{
    if (n > q->cap - q->len)
        return -1;
    memcpy(q->data + q->len, p, n);
    q->len += n;
    return 0;
}
int stream_queue_flush(struct stream_queue *q, int fd)
{
    size_t sent = 0;
    int rc = flush(fd, q->data, q->len, &sent);
    memmove(q->data, q->data + sent, q->len - sent);
    q->len -= sent;
    return rc < 0 ? -1 : 0;
}
int stream_copy(struct stream_buffer *b, int source, int destination, uint32_t events)
{
    if (b->used && (events & STREAM_WRITE)) {
        int rc = flush(destination, b->data, b->used, &b->sent);
        if (rc)
            return rc < 0 ? -1 : 0;
        b->used = b->sent = 0;
    }
    if (!b->used && (events & STREAM_READ)) {
        ssize_t n = read(source, b->data, sizeof b->data);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            return 0;
        if (n <= 0)
            return n ? -1 : 1;
        b->used = (size_t)n;
    }
    return 0;
}

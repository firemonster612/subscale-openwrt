/* What the HTTP/2 check client's two parts share: the client that records each stream's
 * callbacks. h2check.c drives Go's server over a socket;
 * h2check_frames.c feeds hand-built frames to a connection that has no server. */
#ifndef SUBSCALE_TEST_H2CHECK_H
#define SUBSCALE_TEST_H2CHECK_H
#include "h2_wire_fixture.h"
#include "proto/h2.h"
#include <stddef.h>
#include <stdint.h>

enum request_path {
    PATH_STREAM,
    PATH_SMALL,
    PATH_BIG,
    PATH_ECHO,
    PATH_TRAILERS,
    PATH_PING,
    PATH_BAD_LENGTH,
    PATH_OVERLONG,
    PATH_GOAWAY,
    PATH_COUNT
};
struct result {
    uint32_t sid, sum;
    size_t length, headers;
    int status, ended, err;
};
struct client {
    struct h2_conn conn;
    struct result results[PATH_COUNT];
    int fd, ping_acks, settings_acks, bad, consume_at_end, fail_write;
    uint8_t written[1024];
    size_t written_n;
};
extern uint8_t h2check_buffer[H2_BUFFER_SIZE];

/* Sends the request for path and records its stream id. Returns 0, or -1 if refused. */
int h2check_request(struct client *c, enum request_path path, const char *authority);
/* The cases a server cannot be asked to produce, each on a connection with no socket. Leaves
 * c zeroed. */
void h2check_frame_cases(struct client *c, const struct h2_cb *cb);
#endif

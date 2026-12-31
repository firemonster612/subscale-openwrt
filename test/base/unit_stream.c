/* Random readiness sequences must preserve bytes under bounded backpressure. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/stream.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint32_t random_step(uint32_t *seed)
{
    *seed ^= *seed << 13;
    *seed ^= *seed >> 17;
    *seed ^= *seed << 5;
    return *seed;
}
static void relay(uint32_t seed)
{
    const char payload[] = "0123456789abcdef";
    enum {
        TOTAL = 256 * 1024
    };
    int source[2], destination[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, source));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, destination));
    int limit = 2048;
    CHECK(!setsockopt(destination[0], SOL_SOCKET, SO_SNDBUF, &limit, sizeof limit));
    struct stream_buffer b = {0};
    size_t produced = 0, consumed = 0;
    int ended = 0, blocked = 0;
    for (unsigned step = 0; step < 200000 && !ended; step++) {
        if (produced < TOTAL) {
            size_t n = 1 + random_step(&seed) % 16;
            if (n > TOTAL - produced)
                n = TOTAL - produced;
            char bytes[16];
            for (size_t i = 0; i < n; i++)
                bytes[i] = payload[(produced + i) % 16];
            ssize_t written = write(source[0], bytes, n);
            if (written > 0)
                produced += (size_t)written;
            else
                CHECK(errno == EAGAIN);
            if (produced == TOTAL)
                CHECK(!shutdown(source[0], SHUT_WR));
        }
        uint32_t events = random_step(&seed) & 1 ? STREAM_READ : STREAM_WRITE;
        int rc = stream_copy(&b, source[1], destination[0], events);
        CHECK(rc >= 0 && b.sent <= b.used && b.used <= sizeof b.data);
        ended = rc == 1;
        blocked |= b.used > b.sent && step > 500;
        if (step > 1000 && (random_step(&seed) & 1 || ended)) {
            char bytes[1024];
            ssize_t n = read(destination[1], bytes, sizeof bytes);
            if (n > 0) {
                for (ssize_t i = 0; i < n; i++)
                    CHECK(bytes[i] == payload[(consumed + (size_t)i) % 16]);
                consumed += (size_t)n;
            } else
                CHECK(errno == EAGAIN);
        }
    }
    CHECK(ended && produced == TOTAL && blocked && !b.used);
    char bytes[1024];
    ssize_t n;
    while ((n = read(destination[1], bytes, sizeof bytes)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            CHECK(bytes[i] == payload[(consumed + (size_t)i) % 16]);
        consumed += (size_t)n;
    }
    CHECK(consumed == TOTAL);
    close(destination[1]);
    b = (struct stream_buffer){.used = 16};
    memcpy(b.data, payload, 16);
    CHECK(stream_copy(&b, -1, destination[0], STREAM_WRITE) == -1);
    close(destination[0]);
    close(source[0]);
    close(source[1]);
}
/* A queue keeps what the socket refuses, in order, and reports a closed peer. */
static void queue(void)
{
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fd));
    int limit = 2048;
    CHECK(!setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &limit, sizeof limit));
    uint8_t storage[4096], chunk[1024];
    struct stream_queue q = {.data = storage, .cap = sizeof storage};
    uint8_t next = 0;
    size_t received = 0;
    for (unsigned round = 0; round < 64; round++) {
        for (size_t i = 0; i < sizeof chunk; i++)
            chunk[i] = next++;
        while (stream_queue_push(&q, chunk, sizeof chunk)) {
            CHECK(q.len > sizeof storage - sizeof chunk);
            CHECK(!stream_queue_flush(&q, fd[0]));
            uint8_t in[8192];
            ssize_t n = read(fd[1], in, sizeof in);
            for (ssize_t i = 0; i < n; i++)
                CHECK(in[i] == (uint8_t)(received + (size_t)i));
            received += n > 0 ? (size_t)n : 0;
        }
    }
    CHECK(received > 0 && q.len);
    close(fd[1]);
    CHECK(stream_queue_flush(&q, fd[0]) == -1);
    close(fd[0]);
}
int main(void)
{
    queue();
    for (uint32_t seed = 1; seed <= 8; seed++)
        relay(seed);
    int fd[2];
    CHECK(!pipe(fd));
    struct stream_buffer b = {.used = 4};
    memcpy(b.data, "pipe", 4);
    CHECK(!stream_copy(&b, -1, fd[1], STREAM_WRITE) && !b.used);
    char data[4];
    CHECK(read(fd[0], data, sizeof data) == 4 && !memcmp(data, "pipe", 4));
    close(fd[0]);
    close(fd[1]);
    return 0;
}

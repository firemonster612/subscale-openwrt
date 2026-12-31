/* A LocalAPI the test answers by hand, for a client (the CLI) running in another process:
 * a Unix socket in a scratch directory and the --socket flag that points the client at it. */
#ifndef SUBSCALE_TEST_FAKE_LOCALAPI_H
#define SUBSCALE_TEST_FAKE_LOCALAPI_H
#include "base/fmt.h"
#include "base/hex.h"
#include "base/parse.h"
#include "check.h"
#include "scratch.h"
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

struct fake_localapi {
    char dir[64];
    char path[sizeof((struct sockaddr_un *)0)->sun_path];
    char flag[sizeof "--socket=" + sizeof((struct sockaddr_un *)0)->sun_path];
    int server;
    /* The latest request's fixed-length body, NUL-terminated; body_len counts every byte
     * sent, past the buffer too. */
    char body[4096];
    size_t body_len;
};
static inline void fake_localapi_bind(struct fake_localapi *f, const char *name)
{
    scratch_dir(f->dir, sizeof f->dir, name);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    CHECK(fmt(f->path, sizeof f->path, "%s/api", f->dir) < sizeof f->path);
    memcpy(addr.sun_path, f->path, sizeof f->path);
    fmt(f->flag, sizeof f->flag, "--socket=%s", f->path);
    f->server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(f->server >= 0 && !bind(f->server, (struct sockaddr *)&addr, sizeof addr));
}
static inline void fake_localapi_open(struct fake_localapi *f, const char *name)
{
    fake_localapi_bind(f, name);
    CHECK(!listen(f->server, 4));
}
static inline void fake_localapi_keep_body(struct fake_localapi *f, const char *p, size_t n)
{
    size_t at = f->body_len < sizeof f->body - 1 ? f->body_len : sizeof f->body - 1;
    size_t kept = n < sizeof f->body - 1 - at ? n : sizeof f->body - 1 - at;
    memcpy(f->body + at, p, kept);
    f->body[at + kept] = 0;
    f->body_len += n;
}
/* The rest of a request after its head: the bytes read with the head, then the socket. */
struct fake_localapi_rest {
    int fd;
    const char *read;
    size_t left;
};
static inline char fake_localapi_byte(struct fake_localapi_rest *r)
{
    char c;
    if (r->left) {
        r->left--;
        return *r->read++;
    }
    CHECK(read(r->fd, &c, 1) == 1);
    return c;
}
/* Reads a chunked body to its last, empty chunk, keeping what the chunks carry. */
static inline void fake_localapi_chunked(struct fake_localapi *f, struct fake_localapi_rest *r)
{
    size_t size;
    do {
        char c;
        size = 0;
        while ((c = fake_localapi_byte(r)) != '\r') {
            CHECK(hex_digit((unsigned char)c) >= 0);
            size = size * 16 + (size_t)hex_digit((unsigned char)c);
        }
        CHECK(fake_localapi_byte(r) == '\n');
        for (size_t i = 0; i < size; i++) {
            c = fake_localapi_byte(r);
            fake_localapi_keep_body(f, &c, 1);
        }
        CHECK(fake_localapi_byte(r) == '\r' && fake_localapi_byte(r) == '\n');
    } while (size);
}
/* Takes the next connection, waiting up to 2 s; returns -1 if none came. Reads its request
 * head, which must start with request (NULL accepts any), reads its body, fixed-length or
 * chunked, into f->body, and returns the open socket. */
static inline int fake_localapi_accept(struct fake_localapi *f, const char *request)
{
    struct pollfd p = {f->server, POLLIN, 0};
    if (poll(&p, 1, 2000) != 1)
        return -1;
    int fd = accept(f->server, NULL, NULL);
    CHECK(fd >= 0);
    char head[2048] = "";
    size_t used = 0;
    const char *end;
    while (!(end = strstr(head, "\r\n\r\n"))) {
        ssize_t n = read(fd, head + used, sizeof head - used - 1);
        CHECK(n > 0);
        used += (size_t)n;
        head[used] = 0;
    }
    CHECK(!request || !strncmp(head, request, strlen(request)));
    f->body_len = 0;
    f->body[0] = 0;
    const char *chunked = strstr(head, "\r\nTransfer-Encoding: chunked\r\n");
    if (chunked && chunked < end) {
        struct fake_localapi_rest rest = {
            .fd = fd, .read = end + 4, .left = used - (size_t)(end + 4 - head)};
        fake_localapi_chunked(f, &rest);
        return fd;
    }
    const char length[] = "\r\nContent-Length: ";
    const char *value = strstr(head, length);
    if (value && value < end) {
        value += sizeof length - 1;
        uint64_t body;
        CHECK(!parse_u64(value, (size_t)(strstr(value, "\r\n") - value), 10, &body));
        fake_localapi_keep_body(f, end + 4, used - (size_t)(end + 4 - head));
        while (f->body_len < body) {
            ssize_t n = read(fd, head, sizeof head);
            CHECK(n > 0);
            fake_localapi_keep_body(f, head, (size_t)n);
        }
    }
    return fd;
}
/* Answers the next request, which must start with request, with the whole response. */
static inline int fake_localapi_answer(struct fake_localapi *f, const char *request,
                                       const char *response)
{
    int fd = fake_localapi_accept(f, request);
    if (fd < 0)
        return 0;
    CHECK(!write_all(fd, response, strlen(response)));
    close(fd);
    return 1;
}
/* Answers the next request, which must start with request, with status (such as "200 OK")
 * and the n bytes of body. */
static inline void fake_localapi_reply_bytes(struct fake_localapi *f, const char *request,
                                             const char *status, const void *body, size_t n)
{
    char head[128];
    size_t used = fmt(head, sizeof head, "HTTP/1.1 %s\r\nContent-Length: %zu\r\n\r\n", status, n);
    CHECK(used < sizeof head);
    int fd = fake_localapi_accept(f, request);
    CHECK(fd >= 0);
    /* One write: the client may hang up on the head, before a second one. */
    struct iovec parts[] = {{head, used}, {(void *)body, n}};
    CHECK(writev(fd, parts, 2) == (ssize_t)(used + n));
    close(fd);
}
/* fake_localapi_reply_bytes with a NUL-terminated body. */
static inline void fake_localapi_reply(struct fake_localapi *f, const char *request,
                                       const char *status, const char *body)
{
    fake_localapi_reply_bytes(f, request, status, body, strlen(body));
}
static inline void fake_localapi_close(struct fake_localapi *f)
{
    close(f->server);
    scratch_remove(f->dir);
}
#endif

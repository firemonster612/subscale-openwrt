/* A client of the LocalAPI server running in the test's own process: it connects as a
 * chosen uid and runs the event loop while it waits for the server's reply. */
#ifndef SUBSCALE_TEST_LOCALAPI_CLIENT_H
#define SUBSCALE_TEST_LOCALAPI_CLIENT_H
#include "../support/check.h"
#include "../support/loop_drive.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Connects to the socket at path as uid; the server reads the uid from the connection.
 * The returned socket does not block. */
static inline int localapi_test_dial(const char *path, uid_t uid)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    CHECK(strlen(path) < sizeof a.sun_path);
    memcpy(a.sun_path, path, strlen(path) + 1);
    CHECK(seteuid(uid) == 0);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(seteuid(0) == 0);
    return fd;
}
/* Sends request (NULL sends nothing), then runs the loop until the reply read into buf
 * holds want, or the server closes; fails if want never came. Returns the bytes read. */
static inline size_t localapi_test_until(int fd, const char *request, const char *want, char *buf,
                                         size_t cap)
{
    if (request)
        CHECK(send(fd, request, strlen(request), MSG_NOSIGNAL) == (ssize_t)strlen(request));
    size_t used = 0;
    buf[0] = 0;
    for (unsigned pass = 0; pass < 2000 && !strstr(buf, want); pass++) {
        ssize_t got = recv(fd, buf + used, cap - 1 - used, MSG_DONTWAIT);
        if (!got)
            break;
        if (got > 0) {
            used += (size_t)got;
            buf[used] = 0;
            continue;
        }
        CHECK(errno == EAGAIN || errno == EINTR);
        loop_drive(1);
    }
    CHECK(strstr(buf, want));
    return used;
}
#endif

/* Exercise Taildrop long-poll deadlines and admission through the Unix socket. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include "taildrop/taildrop.h"
#include <sys/stat.h>

static void expect(const char *path, const char *query, const char *want)
{
    char request[160], reply[1024];
    fmt(request, sizeof request, "GET /localapi/v0/files/?waitsec=%s HTTP/1.1\r\n\r\n", query);
    int fd = localapi_test_dial(path, 0);
    localapi_test_until(fd, request, want, reply, sizeof reply);
    CHECK(!close(fd));
}

static void pending(int fd)
{
    char b;
    CHECK(recv(fd, &b, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
}

static void waiters(const char *path)
{
    static const char request[] = "GET /localapi/v0/files/?waitsec=2 HTTP/1.1\r\n\r\n";
    const uid_t uid = 65534;
    int fds[32];
    CHECK(!setreuid(uid, 0)); /* the daemon's own uid may write */
    for (unsigned i = 0; i < sizeof fds / sizeof fds[0]; i++) {
        fds[i] = localapi_test_dial(path, uid);
        CHECK(send(fds[i], request, sizeof request - 1, MSG_NOSIGNAL) == sizeof request - 1);
        loop_drive(1);
        pending(fds[i]);
    }
    int excess = localapi_test_dial(path, uid);
    char reply[1024];
    localapi_test_until(excess, request, "503 Service Unavailable", reply, sizeof reply);
    CHECK(!close(excess));
    CHECK(!setreuid(0, 0));

    loop_drive(1500);
    pending(fds[0]);
    loop_drive(500);
    for (unsigned i = 0; i < sizeof fds / sizeof fds[0]; i++) {
        localapi_test_until(fds[i], NULL, "\r\n\r\nnull\n", reply, sizeof reply);
        CHECK(strstr(reply, "200 OK"));
        CHECK(!close(fds[i]));
    }
}

int main(void)
{
    char dir[64], path[96];
    scratch_dir(dir, sizeof dir, "localapi-files");
    CHECK(!chmod(dir, 0755));
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(!loop_init() && !localapi_listen(path));
    taildrop_init(dir, "");
    taildrop_reconfig(7, "a@example.com");
    expect(path, "-1", "\r\n\r\nnull\n");
    expect(path, "%2B0", "\r\n\r\nnull\n");
    if (INTPTR_MAX == INT64_MAX)
        expect(path, "9223372037", "\r\n\r\nnull\n"); /* Go's duration wraps on 64-bit. */
    expect(path, "9223372036854775808", "400 Bad Request");
    waiters(path);
    taildrop_reconfig(0, "");
    localapi_close();
    scratch_remove(dir);
}

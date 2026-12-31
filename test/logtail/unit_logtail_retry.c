/* Compare log uploads and the HTTP Retry-After helper on the same field values. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "logtail/logtail_internal.h"
#include "proto/http_retry.h"
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t retry_ms;
static unsigned uploads;

static void uploaded(unsigned status, uint64_t delay, const char *error)
{
    CHECK(status == 429 && error);
    retry_ms = delay;
    uploads++;
}

static void compare(void)
{
    static const struct {
        const char *value;
        uint64_t generic, upload;
    } cases[] = {
        {"120", 120000, 120000},
        {"Sun, 06 Nov 1994 08:49:37 GMT", 12345, 0},
        {"18446744073709552", 0, UINT64_MAX},
    };

    struct netaddr address = listener_loopback(AF_INET);
    int server = listener_open(&address, SOCK_CLOEXEC);
    const struct logtail_url url = {
        .host = "127.0.0.1", .authority = "127.0.0.1", .path = "/upload", .port = address.port};
    static struct logtail_body body = {.len = 2, .data = "[]"};

    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        const char *value = cases[i].value;
        CHECK(http_retry_after(value, strlen(value), INT64_C(784111764655)) == cases[i].generic);
        CHECK(!logtail_upload_start(&url, &body, uploaded));
        int peer = accept(server, NULL, NULL);
        CHECK(peer >= 0);
        char request[128];
        size_t n =
            strlen("POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n[]");
        CHECK(loop_drive_recv(peer, request, n) == n);
        char reply[192];
        n = fmt(reply, sizeof reply,
                "HTTP/1.1 429 Too Many Requests\r\n"
                "Retry-After: %s\r\nContent-Length: 0\r\n\r\n",
                value);
        CHECK(n < sizeof reply && write(peer, reply, n) == (ssize_t)n);
        for (unsigned step = 0; step < 2000 && uploads == i; step++)
            loop_drive(1);
        CHECK(uploads == i + 1 && retry_ms == cases[i].upload);
        close(peer);
    }
    close(server);
}

int main(void)
{
    CHECK(!loop_init() && !resolve_init(NULL, NULL));
    compare();
    return 0;
}

/* Check the request log emitted by the LocalAPI Unix socket. */
#define _GNU_SOURCE
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "localapi/localapi.h"
#include "localapi_client.h"
#include <sys/stat.h>

static char request_log[LOG_LINE_MAX];
static unsigned request_lines;

static void capture(const char *line, size_t n)
{
    if (!strncmp(line, "localapi: [", 11)) {
        CHECK(n < sizeof request_log);
        memcpy(request_log, line, n);
        request_log[n] = 0;
        request_lines++;
    }
}

static void check_request_log(const char *path)
{
    static const struct {
        const char *request, *status, *log;
        uid_t uid;
    } cases[] = {
        {"POST /localapi/v0/check-prefs HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}", "200 OK",
         "localapi: [POST] /localapi/v0/check-prefs\n", 0},
        {"PUT /localapi/v0/logout HTTP/1.1\r\n\r\n", "400 Bad Request",
         "localapi: [PUT] /localapi/v0/logout\n", 0},
        {"POST /localapi/v0/check-prefs HTTP/1.1\r\n\r\n", "403 Forbidden",
         "localapi: [POST] /localapi/v0/check-prefs\n", 65534},
        {"GET /localapi/v0/status HTTP/1.1\r\n\r\n", "200 OK", "", 0},
        {"HEAD /localapi/v0/status HTTP/1.1\r\n\r\n", "200 OK", "", 0},
        {"OPTIONS /localapi/v0/status HTTP/1.1\r\n\r\n", "200 OK", "", 0},
        {"POST /localapi/v0/missing HTTP/1.1\r\n\r\n", "404 Not Found", "", 0},
        {"POST /localapi/v0/profiles/current HTTP/1.1\r\n\r\n", "405 Method Not Allowed",
         "localapi: [POST] /localapi/v0/profiles/\n", 0},
        {"POST /localapi/v0/check-prefs HTTP/1.1\r\nX-Tailscale-Reason: !!!!\r\n\r\n",
         "400 Bad Request", "", 0},
        {"POST /localapi/v0/check-prefs HTTP/1.1\r\nOrigin: http://foreign.invalid\r\n\r\n",
         "403 Forbidden", "", 0},
    };
    unsigned failures = 0;
    log_printf_tap(capture);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char reply[4096];
        request_log[0] = 0;
        request_lines = 0;
        int fd = localapi_test_dial(path, cases[i].uid);
        localapi_test_until(fd, cases[i].request, cases[i].status, reply, sizeof reply);
        close(fd);
        if (request_lines != (unsigned)(*cases[i].log != 0) || strcmp(request_log, cases[i].log)) {
            fd_printf(2, "request: %sexpected log: %sactual log (%u lines): %s\n", cases[i].request,
                      cases[i].log, request_lines, request_log);
            failures++;
        }
    }
    log_printf_tap(NULL);
    CHECK(!failures);
}

int main(void)
{
    char dir[64], path[96];
    scratch_dir(dir, sizeof dir, "localapi-request-log");
    CHECK(!chmod(dir, 0755));
    fmt(path, sizeof path, "%s/api", dir);
    CHECK(loop_init() == 0 && localapi_listen(path) == 0);
    check_request_log(path);
    scratch_remove(dir);
    return 0;
}

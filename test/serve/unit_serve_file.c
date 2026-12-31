/* Check bounded file streaming, listings and confined Path opens at the HTTP seam. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/syscall_wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "proto/http_date.h"
#include "serve/serve_file_internal.h"
#include "serve/serve_http_internal.h"
#include "serve/serve_tls_internal.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static struct serve_http_conn connection;
static struct serve_http_request request;
static struct serve_scratch scratch;
static unsigned open_calls, open_failures, directory_passes;
static int open_error;

static long test_syscall(long number, const long a[6])
{
    if (number == SYS_getdents64) {
        long n = test_syscall_real(number, a);
        directory_passes += n == 0; /* each pass reads until the directory ends */
        return n;
    }
    if (number == SYS_openat2) {
        open_calls++;
        if (open_failures) {
            open_failures--;
            errno = open_error;
            return -1;
        }
    }
    return test_syscall_real(number, a);
}

static void open_request(const char *path, const char *mount)
{
    loop_timer_stop(&connection.stream.timer);
    memset(&connection, 0, sizeof connection);
    connection.file.fd = -1;
    serve_http_enter(&connection, SERVE_HTTP_HEAD); /* a plain connection's first step */
    connection.exchange.done[0] = 1;
    serve_file(&connection, &request, path, mount, &scratch);
    CHECK(connection.phase == SERVE_HTTP_LOCAL);
    CHECK(connection.exchange.head_used < sizeof connection.head);
    connection.head[connection.exchange.head_used] = 0;
}
static void listing_mutation(const char *root)
{
    char path[1024];
    fmt(path, sizeof path, "%s/added", root);
    strcpy(request.path, "/");
    open_request(root, "/");
    const char *header = strstr(connection.head, "Content-Length: ");
    CHECK(header);
    size_t length = strtoul(header + sizeof "Content-Length: " - 1, NULL, 10);
    const char *body = strstr(connection.head, "\r\n\r\n");
    CHECK(body);
    size_t received = connection.exchange.head_used - (size_t)(body + 4 - connection.head);
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0);
    close(fd);
    enum serve_piece next;
    while ((next = serve_file_next(&connection)) == SERVE_PIECE_READY)
        received += connection.exchange.head_used;
    CHECK(next == SERVE_PIECE_END && received == length);
    CHECK(!unlink(path));
}
static void confined_open_retries(const char *root)
{
    strcpy(request.path, "/target");
    open_calls = 0;
    open_failures = 2;
    open_error = EAGAIN;
    open_request(root, "/");
    CHECK(strstr(connection.head, "200 OK\r\n") && open_calls == 3);
    serve_file_close(&connection);

    open_calls = 0;
    open_failures = 1;
    open_error = EINTR;
    open_request(root, "/");
    CHECK(strstr(connection.head, "200 OK\r\n") && open_calls == 2);
    serve_file_close(&connection);

    open_calls = 0;
    open_failures = 32;
    open_error = EAGAIN;
    open_request(root, "/");
    CHECK(strstr(connection.head, "500 Internal Server Error\r\n") && open_calls == 17);
    CHECK(errno == EAGAIN);

    open_calls = open_failures = 0;
    strcpy(request.path, "/missing");
    open_request(root, "/");
    CHECK(strstr(connection.head, "404 Not Found\r\n") && open_calls == 1);
}
static void linked_index(const char *root, const char *outside)
{
    int dir = open(root, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    CHECK(!mkdirat(dir, "nested", 0700));
    int fd = openat(dir, "target", O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(fd >= 0 && !write_all(fd, "linked index\n", sizeof "linked index\n" - 1));
    close(fd);
    confined_open_retries(root);
    CHECK(!symlinkat("../target", dir, "nested/index.html"));
    strcpy(request.path, "/nested/");
    open_request(root, "/");
    CHECK(serve_file_next(&connection) == SERVE_PIECE_READY);
    CHECK(connection.exchange.head_used == sizeof "linked index\n" - 1);
    CHECK(!memcmp(connection.head, "linked index\n", connection.exchange.head_used));
    CHECK(serve_file_next(&connection) == SERVE_PIECE_END);
    CHECK(!unlinkat(dir, "nested/index.html", 0));

    char destination[1024];
    fmt(destination, sizeof destination, "../..%s", strrchr(outside, '/'));
    CHECK(!symlinkat(destination, dir, "nested/index.html"));
    open_request(root, "/");
    CHECK(strstr(connection.head, "<a href=\"index.html\">index.html</a>"));
    CHECK(serve_file_next(&connection) == SERVE_PIECE_END);
    CHECK(!unlinkat(dir, "nested/index.html", 0));
    CHECK(!unlinkat(dir, "nested", AT_REMOVEDIR));
    CHECK(!unlinkat(dir, "target", 0));
    close(dir);
}
static void unknown_entry_types(const char *root)
{
    int dir = open(root, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    CHECK(!mkdirat(dir, "folder", 0700));
    CHECK(!symlinkat("folder", dir, "link"));
    CHECK(serve_file_entry_is_dir(dir, "folder", DT_UNKNOWN) == 1);
    CHECK(serve_file_entry_is_dir(dir, "link", DT_UNKNOWN) == 0);
    errno = 0;
    CHECK(serve_file_entry_is_dir(dir, "missing", DT_UNKNOWN) == -1 && errno == ENOENT);
    CHECK(serve_file_entry_is_dir(dir, "missing", DT_DIR) == 1);
    CHECK(!unlinkat(dir, "link", 0));
    CHECK(!unlinkat(dir, "folder", AT_REMOVEDIR));
    close(dir);
}
/* A large listing reads the directory a few times, not once per row, in name order. Names
 * of pad extra bytes fill a pass's batch by bytes before count, at least per_pass a pass. */
static void listing_passes(const char *root, unsigned pad, unsigned per_pass)
{
    enum {
        ENTRIES = 300
    };
    char padding[256];
    memset(padding, 'x', pad);
    padding[pad] = 0;
    int dir = open(root, O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0);
    for (unsigned i = 0; i < ENTRIES; i++) {
        char name[288];
        unsigned k = (i * 7) % ENTRIES; /* created out of order */
        fmt(name, sizeof name, "f%03u<&>%s", k, padding);
        if (k % 50)
            CHECK(close(openat(dir, name, O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0);
        else
            CHECK(!mkdirat(dir, name, 0700));
    }
    strcpy(request.path, "/");
    directory_passes = 0;
    open_request(root, "/");
    CHECK(strstr(connection.head, "Transfer-Encoding: chunked\r\n") ||
          strstr(connection.head, "Content-Length: "));
    static char body[ENTRIES * 640];
    size_t used = 0;
    enum serve_piece next;
    while ((next = serve_file_next(&connection)) == SERVE_PIECE_READY) {
        CHECK(connection.exchange.head_used <= sizeof body - used);
        memcpy(body + used, connection.head, connection.exchange.head_used);
        used += connection.exchange.head_used;
    }
    CHECK(next == SERVE_PIECE_END);
    body[used] = 0;
    char *at = strstr(body, "<pre>\n");
    CHECK(at);
    at += sizeof "<pre>\n" - 1;
    for (unsigned i = 0; i < ENTRIES; i++) {
        char row[640];
        const char *slash = i % 50 ? "" : "/";
        size_t n =
            fmt(row, sizeof row, "<a href=\"f%03u%%3C&%%3E%s%s\">f%03u&lt;&amp;&gt;%s%s</a>\n", i,
                padding, slash, i, padding, slash);
        CHECK(!strncmp(at, row, n));
        at += n;
    }
    CHECK_STR(at, "</pre>\n");
    fd_printf(1, "listing of %u %u-byte names: %u directory passes\n", ENTRIES, 8 + pad,
              directory_passes);
    CHECK(directory_passes <= 2 + ENTRIES / per_pass);
    for (unsigned i = 0; i < ENTRIES; i++) {
        char name[288];
        fmt(name, sizeof name, "f%03u<&>%s", i, padding);
        CHECK(!unlinkat(dir, name, i % 50 ? 0 : AT_REMOVEDIR));
    }
    close(dir);
}
static void listing_validators(const char *root)
{
    strcpy(request.path, "/");
    strcpy(request.ifnone, "*");
    open_request(root, "/");
    CHECK(strstr(connection.head, "200 OK\r\n"));
    CHECK(serve_file_next(&connection) == SERVE_PIECE_END);

    struct stat st;
    CHECK(!stat(root, &st));
    CHECK(!http_date_format(request.modified, st.st_mtime));
    strcpy(request.ifnone, "\"unused\"");
    open_request(root, "/");
    CHECK(strstr(connection.head, "304 Not Modified\r\n"));
    CHECK(!strstr(connection.head, "Last-Modified:"));
    CHECK(serve_file_next(&connection) == SERVE_PIECE_END);
    request.modified[0] = request.ifnone[0] = 0;
}
int main(void)
{
    CHECK(!loop_init());
    char path[1024];
    int fd = scratch_file(path, sizeof path, "serve-file");
    CHECK(fd >= 0);
    unsigned char data[2048];
    for (size_t i = 0; i < sizeof data; i++)
        data[i] = (unsigned char)i;
    for (unsigned i = 0; i < 16; i++)
        CHECK(!write_all(fd, data, sizeof data));
    close(fd);
    memcpy(request.method, "GET", sizeof "GET");
    memcpy(request.path, "/data.bin", sizeof "/data.bin");
    open_request(path, "/data.bin");
    CHECK(strstr(connection.head, "200 OK\r\n"));
    CHECK(strstr(connection.head, "Content-Length: 32768\r\n"));
    CHECK(strstr(connection.head, "Content-Type: application/octet-stream\r\n"));
    unsigned blocks = 0;
    while (serve_file_next(&connection)) {
        CHECK(connection.exchange.head_used == sizeof data);
        CHECK(!memcmp(connection.head, data, sizeof data));
        blocks++;
    }
    CHECK(blocks == 16 && connection.file.fd == -1);
    char root[1024];
    scratch_dir(root, sizeof root, "serve-dir");
    listing_mutation(root);
    linked_index(root, path);
    unknown_entry_types(root);
    listing_validators(root);
    listing_passes(root, 0, 64);
    listing_passes(root, 200, 8);
    CHECK(!rmdir(root));
    CHECK(!unlink(path));
    fd_printf(1, "size struct serve_http_conn: %zu bytes\n", sizeof connection);
    fd_printf(1, "size struct serve_http_request: %zu bytes\n", sizeof request);
    fd_printf(1, "size struct serve_tls: %zu bytes\n", sizeof(struct serve_tls));
    return 0;
}

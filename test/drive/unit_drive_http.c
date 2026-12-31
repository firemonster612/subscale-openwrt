/* Exercise token routing and WebDAV file operations through a connected socket. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char token[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static void request(const char *root, const char *method, const char *path, const char *rest,
                    const char *expected)
{
    static struct drive_worker worker;
    char *pairs[] = {"docs", (char *)root};
    const struct drive_shares shares = {.token = token, .pairs = pairs, .count = 2};
    int fd[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    fd_printf(fd[0], "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n%s", method, path,
              rest);
    CHECK(!shutdown(fd[0], SHUT_WR));
    drive_connection(&worker, fd[1], &shares);
    close(fd[1]);
    char reply[1024];
    ssize_t n = read(fd[0], reply, sizeof reply - 1);
    CHECK(n > 0);
    reply[n] = 0;
    CHECK_ROW(path, !strncmp(reply, expected, strlen(expected)));
    close(fd[0]);
}

static void routes(const char *root)
{
    char path[256];
    request(root, "GET", "/wrong/docs", "\r\n", "HTTP/1.1 403 Forbidden\r\n");
    fmt(path, sizeof path, "/%s", token);
    request(root, "GET", path, "\r\n", "HTTP/1.1 400 Bad Request\r\n");
    fmt(path, sizeof path, "/%s/other", token);
    request(root, "GET", path, "\r\n", "HTTP/1.1 404 Not Found\r\n");
    fmt(path, sizeof path, "/%s/docs/%%2e%%2e/%%2e%%2e/docs", token);
    request(root, "GET", path, "\r\n", "HTTP/1.1 403 Forbidden\r\n");
    fmt(path, sizeof path, "/./%s//docs/%%66ile", token);
    request(root, "GET", path, "\r\n", "HTTP/1.1 200 OK\r\n");
}

static void mutations(const char *root)
{
    char path[256], disk[SCRATCH_PATH_MAX];
    fmt(path, sizeof path, "/%s/docs/new", token);
    request(root, "PUT", path, "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            "HTTP/1.1 201 Created\r\n");
    fmt(disk, sizeof disk, "%s/new", root);
    scratch_check_file(disk, "abc");
    request(root, "COPY", path, "Destination: /file\r\nOverwrite: F\r\n\r\n",
            "HTTP/1.1 412 Precondition Failed\r\n");
    request(root, "MOVE", path, "Destination: /moved\r\nDepth: 0\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n");
    request(root, "MOVE", path, "Destination: /moved\r\n\r\n", "HTTP/1.1 201 Created\r\n");
    fmt(path, sizeof path, "/%s/docs/moved", token);
    request(root, "DELETE", path, "\r\n", "HTTP/1.1 204 No Content\r\n");
    request(root, "DELETE", path, "\r\n", "HTTP/1.1 404 Not Found\r\n");
    request(root, "MKCOL", path, "\r\n", "HTTP/1.1 201 Created\r\n");
    request(root, "LOCK", path, "\r\n", "HTTP/1.1 400 Bad Request\r\n");
}

static void unicode_lookup(const char *root)
{
    char disk[SCRATCH_PATH_MAX], href[256];
    fmt(disk, sizeof disk, "%s/\xc3\xa9", root);
    CHECK(!mkdir(disk, 0755));
    fmt(disk, sizeof disk, "%s/\xc3\xa9/\xc3\x85", root);
    write_file(disk, "composed");
    fmt(href, sizeof href, "/%s/docs/e%%CC%%81/A%%CC%%8A", token);
    request(root, "GET", href, "\r\n", "HTTP/1.1 200 OK\r\n");
    request(root, "PUT", href, "Content-Length: 3\r\n\r\nnew", "HTTP/1.1 201 Created\r\n");
    scratch_check_file(disk, "new");

    fmt(disk, sizeof disk, "%s/\xc3\xa9/A\xcc\x8a", root);
    write_file(disk, "exact");
    request(root, "PUT", href, "Content-Length: 3\r\n\r\nyes", "HTTP/1.1 201 Created\r\n");
    scratch_check_file(disk, "yes");
    fmt(disk, sizeof disk, "%s/\xc3\xa9/\xc3\x85", root);
    scratch_check_file(disk, "new");

    /* The third equivalent spelling must select the first entry in directory order. */
    char dir_path[SCRATCH_PATH_MAX];
    fmt(dir_path, sizeof dir_path, "%s/\xc3\xa9", root);
    DIR *dir = opendir(dir_path);
    CHECK(dir);
    const struct dirent *entry;
    do {
        entry = readdir(dir);
    } while (entry && entry->d_name[0] == '.');
    CHECK(entry);
    fmt(disk, sizeof disk, "%s/%s", dir_path, entry->d_name);
    CHECK(!closedir(dir));
    fmt(href, sizeof href, "/%s/docs/e%%CC%%81/%%E2%%84%%AB", token);
    request(root, "DELETE", href, "\r\n", "HTTP/1.1 204 No Content\r\n");
    CHECK(access(disk, F_OK) && errno == ENOENT);
}

static void delete_siblings_after_error(const char *root)
{
    char tree[SCRATCH_PATH_MAX], a[SCRATCH_PATH_MAX], b[SCRATCH_PATH_MAX];
    fmt(tree, sizeof tree, "%s/delete-tree", root);
    fmt(a, sizeof a, "%s/a", tree);
    fmt(b, sizeof b, "%s/b", tree);
    CHECK(!mkdir(tree, 0777) && !chmod(tree, 0777));
    CHECK(!mkdir(a, 0755) && !mkdir(b, 0755));

    DIR *dir = opendir(tree);
    CHECK(dir);
    const struct dirent *entry;
    do {
        entry = readdir(dir);
    } while (entry && entry->d_name[0] == '.');
    CHECK(entry);
    const char *blocked = entry->d_name[0] == 'a' ? a : b;
    const char *sibling = blocked == a ? b : a;
    CHECK(!closedir(dir));
    char kept[SCRATCH_PATH_MAX];
    fmt(kept, sizeof kept, "%s/kept", blocked);
    write_file(kept, "blocked");
    CHECK(!chmod(blocked, 0555) && !chmod(root, 0755));

    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (!getuid())
            CHECK(!setuid(65534));
        char path[256];
        fmt(path, sizeof path, "/%s/docs/delete-tree", token);
        request(root, "DELETE", path, "\r\n", "HTTP/1.1 405 Method Not Allowed\r\n");
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(access(sibling, F_OK) && errno == ENOENT);
    CHECK(!access(kept, F_OK) && !chmod(blocked, 0755));
}

int main(void)
{
    static uint64_t generation;
    drive_lock_init(&generation, 1, 1000);
    char root[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX];
    scratch_unused_file(root, path, sizeof root, "drive-http");
    write_file(path, "test\n");
    char href[128];
    fmt(href, sizeof href, "/%s/docs/file", token);
    request(root, "PROPFIND", href, "Depth: 0\r\n\r\n", "HTTP/1.1 207 Multi-Status\r\n");
    routes(root);
    mutations(root);
    unicode_lookup(root);
    delete_siblings_after_error(root);
    scratch_remove(root);
    return 0;
}

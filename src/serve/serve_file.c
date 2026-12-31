/* Confine Path requests to their configured root and stream regular files. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/stream.h"
#include "httpfile/httpfile.h"
#include "proto/http1.h"
#include "serve/serve_file_internal.h"
#include "serve/serve_http_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    SERVE_FILE_OPEN_RETRIES = 16
};

static int serve_file_open(int root, const char *path)
{
    const struct open_how how = {.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK,
                                 .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS};
    /* A concurrent rename can race with the kernel's ref-walk retry too. */
    for (unsigned retries = 0;; retries++) {
        int fd = (int)syscall(SYS_openat2, root, *path ? path : ".", &how, sizeof how);
        if (fd >= 0 || (errno != EAGAIN && errno != EINTR) || retries == SERVE_FILE_OPEN_RETRIES)
            return fd;
    }
}
void serve_file_close(struct serve_http_conn *c)
{
    if (c->file.fd >= 0)
        close(c->file.fd);
    c->file.fd = -1;
    c->file.left = 0;
    c->file.body = SERVE_FILE_BYTES;
    c->file.listing = SERVE_LISTING_PREFIX;
}
static void file_error(struct serve_http_conn *c)
{
    unsigned code = errno == ENOENT || errno == ENOTDIR                         ? 404
        : errno == EACCES || errno == EPERM || errno == EXDEV || errno == ELOOP ? 403
                                                                                : 500;
    serve_file_close(c);
    if (code == 404)
        serve_http_error(c, code);
    else {
        const char *body =
            code == 403 ? "403 Forbidden\n" : "an error occurred reading the file or directory\n";
        serve_http_reply(c, code, body, strlen(body));
    }
}
static void local_redirect(struct serve_http_conn *c, const struct serve_http_request *r,
                           const char *mount, const char *relative)
{
    const char *query = strchr(r->target, '?');
    char location[SERVE_HEAD_MAX];
    if (fmt(location, sizeof location, "%s%s%s", mount, relative, query ? query : "") >=
        sizeof location) {
        serve_http_error(c, 500);
        return;
    }
    const struct http1_header h[] = {{"Location", location}};
    serve_file_close(c);
    serve_http_respond(c, 301, h, 1, "", 0);
}
static void directory(struct serve_http_conn *c, const struct serve_http_request *r,
                      struct stat *st, const char *mount, int root, struct serve_scratch *scratch)
{
    size_t mn = strlen(mount), pn = strlen(r->path);
    if (pn + 1 == mn && !strncmp(r->path, mount, pn) && mount[pn] == '/') {
        serve_file_close(c);
        serve_http_redirect(c, r, mount, scratch);
        return;
    }
    size_t prefix = mn > 1 && mount[mn - 1] == '/' ? mn - 1 : mn;
    const char *relative = r->path;
    if (strcmp(mount, "/") != 0) {
        if (strncmp(relative, mount, prefix) != 0) {
            errno = ENOENT;
            file_error(c);
            return;
        }
        relative += prefix;
    }
    if (pn >= 11 && !strcmp(r->path + pn - 11, "/index.html")) {
        local_redirect(c, r, mount, "./");
        return;
    }
    char *path = scratch->line;
    serve_http_clean_path(path, relative);
    c->file.fd = serve_file_open(root, path + 1);
    if (c->file.fd < 0 || fstat(c->file.fd, st)) {
        file_error(c);
        return;
    }
    const char *name = strrchr(r->path, '/');
    name = name ? name + 1 : r->path;
    if (S_ISDIR(st->st_mode) && pn && r->path[pn - 1] != '/') {
        char target[SERVE_HEAD_MAX];
        fmt(target, sizeof target, "%s/", name);
        local_redirect(c, r, mount, target);
        return;
    }
    if (!S_ISDIR(st->st_mode) && pn && r->path[pn - 1] == '/') {
        char target[SERVE_HEAD_MAX];
        const char *base = strrchr(path, '/');
        fmt(target, sizeof target, "../%s", base ? base + 1 : path);
        local_redirect(c, r, mount, target);
        return;
    }
    if (S_ISDIR(st->st_mode)) {
        size_t end = strlen(path);
        if (end > 1)
            end++;
        static const char index_name[] = "index.html";
        int fd = -1;
        if (end <= sizeof scratch->line - sizeof index_name) {
            path[end - 1] = '/';
            memcpy(path + end, index_name, sizeof index_name);
            fd = serve_file_open(root, path + 1);
        }
        struct stat index;
        if (fd >= 0 && !fstat(fd, &index) && S_ISREG(index.st_mode)) {
            close(c->file.fd);
            c->file.fd = fd;
            *st = index;
            name = index_name;
        } else if (fd >= 0)
            close(fd);
    }
    if (serve_file_content(c, r, st, name, scratch))
        file_error(c);
}
void serve_file(struct serve_http_conn *c, const struct serve_http_request *r, const char *path,
                const char *mount, struct serve_scratch *scratch)
{
    c->file.fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat st;
    if (c->file.fd < 0 || fstat(c->file.fd, &st)) {
        file_error(c);
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        int root = c->file.fd;
        c->file.fd = -1;
        directory(c, r, &st, mount, root, scratch);
        close(root);
        return;
    }
    if (strcmp(mount, r->path) != 0) {
        errno = ENOENT;
        file_error(c);
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        serve_file_close(c);
        serve_http_reply(c, 500, "not a file or directory\n",
                         sizeof "not a file or directory\n" - 1);
        return;
    }
    if (serve_file_content(c, r, &st, mount, scratch)) {
        errno = EIO;
        file_error(c);
    }
}
enum serve_piece serve_file_next(struct serve_http_conn *c)
{
    if (c->file.fd < 0)
        return SERVE_PIECE_END;
    if (c->exchange.is_head) {
        serve_file_close(c);
        return SERVE_PIECE_END;
    }
    if (c->file.body == SERVE_FILE_LISTING)
        return serve_file_dir_next(c);
    ssize_t n = httpfile_body_next(&c->file.content, c->file.fd, c->head, STREAM_BUFFER_SIZE);
    if (n < 0)
        return SERVE_PIECE_FAILED;
    if (!n) {
        serve_file_close(c);
        return SERVE_PIECE_END;
    }
    c->exchange.head_used = (size_t)n;
    c->exchange.head_sent = 0;
    return SERVE_PIECE_READY;
}

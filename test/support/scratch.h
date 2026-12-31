/* Scratch directories and files for tests, always under $TMPDIR (the dev container sets it
 * to /work/.cache/tmp, never the host's /tmp), and whole-file reads and writes. */
#ifndef SUBSCALE_TEST_SCRATCH_H
#define SUBSCALE_TEST_SCRATCH_H
#ifndef _GNU_SOURCE
#error "Define _GNU_SOURCE before the first include: scratch files need mkdtemp and nftw."
#endif
#include "base/fmt.h"
#include "check.h"
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    SCRATCH_PATH_MAX = PATH_MAX
};
static inline void scratch_template(char *out, size_t cap, const char *name)
{
    const char *tmp = getenv("TMPDIR");
    CHECK(tmp && *tmp && strcmp(tmp, "/tmp") && strncmp(tmp, "/tmp/", 5));
    CHECK(fmt(out, cap, "%s/%s-XXXXXX", tmp, name) < cap);
}
/* A new empty directory; its path goes to out. */
static inline void scratch_dir(char *out, size_t cap, const char *name)
{
    scratch_template(out, cap, name);
    CHECK(mkdtemp(out));
}
/* An absent file inside a new scratch directory. Both buffers hold cap bytes.
 * Remove the directory with scratch_remove after using the path. */
static inline void scratch_unused_file(char *dir, char *path, size_t cap, const char *name)
{
    scratch_dir(dir, cap, name);
    CHECK(fmt(path, cap, "%s/file", dir) < cap);
}
/* A new empty file open for reading and writing; its path goes to out. */
static inline int scratch_file(char *out, size_t cap, const char *name)
{
    scratch_template(out, cap, name);
    int fd = mkstemp(out);
    CHECK(fd >= 0);
    return fd;
}
static inline int scratch_remove_one(const char *path, const struct stat *st, int type,
                                     struct FTW *ftw)
{
    (void)st;
    (void)ftw;
    return type == FTW_DP ? rmdir(path) : unlink(path);
}
/* Removes path and everything under it. */
static inline void scratch_remove(const char *path)
{
    CHECK(!nftw(path, scratch_remove_one, 16, FTW_DEPTH | FTW_PHYS));
}
/* Runs body in a child process chrooted into a new scratch directory that holds an empty
 * /etc, then removes the directory, even after a failed child. Needs root. Returns whether
 * the child exited 0. */
static inline int scratch_chroot(const char *name, void (*body)(void))
{
    char root[SCRATCH_PATH_MAX];
    scratch_dir(root, sizeof root, name);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!chroot(root) && !chdir("/") && !mkdir("/etc", 0755));
        body();
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    scratch_remove(root);
    return WIFEXITED(status) && !WEXITSTATUS(status);
}

/* Reads the whole file into out, NUL-terminated; returns its length. */
static inline size_t read_file(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    size_t used = 0;
    ssize_t n;
    while ((n = read(fd, out + used, cap - used - 1)) > 0)
        used += (size_t)n;
    CHECK(!n && used < cap - 1);
    out[used] = 0;
    close(fd);
    return used;
}
static inline void scratch_check_file(const char *path, const char *expected)
{
    char buf[1024];
    size_t n = read_file(path, buf, sizeof buf);
    size_t len = strlen(expected);
    CHECK(n == len);
    CHECK(!memcmp(buf, expected, len));
}
/* Replaces the file's contents with text. */
static inline void write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0 && !write_all(fd, text, strlen(text)));
    close(fd);
}
#endif

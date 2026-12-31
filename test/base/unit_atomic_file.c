/* Atomic writes check the resolved destination before replacing its directory entry, and set
 * the mode exactly. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/atomic_file.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void stream_cleanup(const char *dir)
{
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
    CHECK(dirfd >= 0 && !mkdirat(dirfd, "target", 0700));
    char tmp[] = "target.tmp";
    struct atomic_file file;
    int fd = atomic_file_begin(&file, dirfd, "target", tmp, 0600, ATOMIC_FILE_EXCLUSIVE);
    CHECK(fd >= 0 && write(fd, "ab", 2) == 2);
    errno = ENOSPC;
    atomic_file_abort(&file);
    CHECK(errno == ENOSPC);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    CHECK(faccessat(dirfd, tmp, F_OK, 0) == -1 && errno == ENOENT);

    fd = atomic_file_begin(&file, dirfd, "target", tmp, 0600, ATOMIC_FILE_EXCLUSIVE);
    CHECK(fd >= 0 && write(fd, "cd", 2) == 2);
    CHECK(atomic_file_commit(&file) == -1 && errno == EISDIR);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    CHECK(faccessat(dirfd, tmp, F_OK, 0) == -1 && errno == ENOENT);
    CHECK(!unlinkat(dirfd, "target", AT_REMOVEDIR) && !close(dirfd));
}

int main(void)
{
    char dir[256], target[256], link[256];
    scratch_dir(dir, sizeof dir, "atomic");
    CHECK(fmt(target, sizeof target, "%s/target", dir) < sizeof target);
    CHECK(fmt(link, sizeof link, "%s/link", dir) < sizeof link);
    CHECK(mkdir(target, 0700) == 0 && symlink(target, link) == 0);
    CHECK(atomic_file_write(link, "b", 1, 0600) < 0);
    struct stat st;
    CHECK(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
    CHECK(rmdir(target) == 0 && mkfifo(target, 0600) == 0);
    CHECK(atomic_file_write(target, "b", 1, 0600) < 0);
    CHECK(lstat(target, &st) == 0 && S_ISFIFO(st.st_mode));
    CHECK(unlink(target) == 0 && atomic_file_write(target, "a", 1, 0600) == 0);
    CHECK(atomic_file_write(link, "b", 1, 0600) == 0);
    CHECK(lstat(link, &st) == 0 && S_ISREG(st.st_mode));
    int fd = open(target, O_RDONLY);
    char byte;
    CHECK(fd >= 0 && read(fd, &byte, 1) == 1 && byte == 'a');
    CHECK(close(fd) == 0 && unlink(link) == 0);
    /* The mode is applied exactly, whatever the umask. */
    mode_t mask = umask(0277);
    CHECK(atomic_file_write(target, "cd", 2, 0644) == 0);
    umask(mask);
    char bytes[3] = "";
    CHECK(stat(target, &st) == 0 && (st.st_mode & 0777) == 0644);
    fd = open(target, O_RDONLY);
    CHECK(fd >= 0 && read(fd, bytes, sizeof bytes) == 2 && !strcmp(bytes, "cd") && !close(fd));
    char missing[300];
    CHECK(fmt(missing, sizeof missing, "%s/missing/file", dir) < sizeof missing);
    errno = 0;
    CHECK(atomic_file_write(missing, "b", 1, 0600) < 0 && errno == ENOENT);
    CHECK(unlink(target) == 0);
    stream_cleanup(dir);
    CHECK(rmdir(dir) == 0);
    return 0;
}

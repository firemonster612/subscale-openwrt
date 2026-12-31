/* fs_mkdir_all makes each missing directory at mode less the umask, keeps the caller's path
 * intact, and reports the prefix it could not make; fs_make_state_dir also makes a state
 * directory named tailscale private. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/fs.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    char dir[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX], copy[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "fs");
    mode_t mask = umask(027);

    fmt(path, sizeof path, "%s/a//b/", dir);
    strcpy(copy, path);
    CHECK(!fs_mkdir_all(path, 0755, NULL) && !strcmp(path, copy));
    CHECK(!fs_mkdir_all(path, 0755, NULL));
    struct stat st;
    fmt(path, sizeof path, "%s/a/b", dir);
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0750 && !rmdir(path));

    /* A file on the way: the error names the prefix below it; a file at the end is accepted. */
    fmt(path, sizeof path, "%s/a/file", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    CHECK(!fs_mkdir_all(path, 0755, NULL));
    fmt(path, sizeof path, "%s/a/file/c/d", dir);
    strcpy(copy, path);
    size_t failed = 0;
    errno = 0;
    CHECK(fs_mkdir_all(path, 0755, &failed) == -1 && errno == ENOTDIR);
    CHECK(!strcmp(path, copy) && failed == strlen(dir) + strlen("/a/file/c"));
    errno = 0;
    CHECK(fs_mkdir_all(path, 0755, NULL) == -1 && errno == ENOTDIR);

    path[0] = 0;
    CHECK(fs_mkdir_all(path, 0755, &failed) == -1 && errno == ENOENT && !failed);
    umask(mask);

    /* fs_make_state_dir makes a directory named tailscale private, and only that one. */
    fmt(path, sizeof path, "%s/a/tailscale", dir);
    CHECK(!mkdir(path, 0755) && !chmod(path, 0755) && !fs_make_state_dir(path, NULL));
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0700 && !rmdir(path));
    fmt(path, sizeof path, "%s/a/other", dir);
    CHECK(!mkdir(path, 0755) && !chmod(path, 0755) && !fs_make_state_dir(path, NULL));
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0755 && !rmdir(path));
    fmt(path, sizeof path, "%s/a/file", dir);
    CHECK(!unlink(path));
    fmt(path, sizeof path, "%s/a", dir);
    CHECK(!rmdir(path) && !rmdir(dir));
    return 0;
}

/* Write, sync and rename a bounded temporary file alongside its destination. */
#define _GNU_SOURCE
#include "base/atomic_file.h"
#include "base/fmt.h"
#include "base/fs.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int atomic_file_begin(struct atomic_file *f, int dirfd, const char *name, char *temporary,
                      mode_t mode, enum atomic_file_temp kind)
{
    int fd;
    if (kind == ATOMIC_FILE_MKSTEMP) {
        if (dirfd != AT_FDCWD) {
            errno = EINVAL;
            return -1;
        }
        fd = mkstemp(temporary);
    } else {
        if (kind == ATOMIC_FILE_REMOVE_STALE && unlinkat(dirfd, temporary, 0) && errno != ENOENT)
            return -1;
        fd = openat(dirfd, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    }
    if (fd < 0)
        return -1;
    *f = (struct atomic_file){.name = name, .temporary = temporary, .dirfd = dirfd, .fd = fd};
    if (kind == ATOMIC_FILE_MKSTEMP && fchmod(fd, mode)) {
        atomic_file_abort(f);
        return -1;
    }
    return fd;
}

void atomic_file_abort(struct atomic_file *f)
{
    int error = errno;
    if (f->fd >= 0)
        close(f->fd);
    unlinkat(f->dirfd, f->temporary, 0);
    errno = error;
}

int atomic_file_commit(struct atomic_file *f)
{
    if (!fsync(f->fd)) {
        int rc = close(f->fd);
        f->fd = -1;
        if (!rc && !renameat(f->dirfd, f->temporary, f->dirfd, f->name))
            return 0;
    }
    atomic_file_abort(f);
    return -1;
}

int atomic_file_write(const char *path, const void *data, size_t len, mode_t mode)
{
    struct stat st;
    if (stat(path, &st) == 0 && !S_ISREG(st.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    char tmp[1024];
    if (fmt(tmp, sizeof tmp, "%s.tmp-XXXXXX", path) >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    struct atomic_file file;
    int fd = atomic_file_begin(&file, AT_FDCWD, path, tmp, mode, ATOMIC_FILE_MKSTEMP);
    if (fd < 0)
        return -1;
    if (write_all(fd, data, len)) {
        atomic_file_abort(&file);
        return -1;
    }
    return atomic_file_commit(&file);
}

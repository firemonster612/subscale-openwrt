/* Make a directory, optionally creating its missing parents. */
#include "base/fs.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

int fs_mkdir(const char *path, mode_t mode)
{
    return mkdir(path, mode);
}

int fs_mkdir_all(char *path, mode_t mode, size_t *failed)
{
    /* The first character never ends a component; an empty path fails in mkdir(""). */
    for (char *p = *path ? path + 1 : path;; p++) {
        if (*p && *p != '/')
            continue;
        char end = *p;
        *p = 0;
        int rc = fs_mkdir(path, mode);
        *p = end;
        if (rc && errno != EEXIST) {
            if (failed)
                *failed = (size_t)(p - path);
            return -1;
        }
        if (!end)
            return 0;
    }
}

int fs_make_state_dir(char *dir, size_t *failed)
{
    if (fs_mkdir_all(dir, 0700, failed))
        return -1;
    const char *base = strrchr(dir, '/');
    struct stat st;
    if (strcmp(base ? base + 1 : dir, "tailscale") != 0)
        return 0;
    if (stat(dir, &st))
        return -2;
    if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -2;
    }
    return (st.st_mode & 0777) == 0700 || !chmod(dir, 0700) ? 0 : -2;
}

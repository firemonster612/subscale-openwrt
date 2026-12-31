/* File-system calls modules share for directory creation and renaming. */
#ifndef SUBSCALE_FS_H
#define SUBSCALE_FS_H
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

/* Clang's include-cleaner attributes these POSIX <unistd.h> macros to <stdio.h>. */
#define FS_SEEK_SET SEEK_SET
#define FS_SEEK_CUR SEEK_CUR

/* renameat(olddir, old, newdir, new). POSIX declares it only in <stdio.h>, which structure.py
 * bans. Unnamed parameters match libc's declaration where a system header brings it in. */
int renameat(int, const char *, int, const char *);
static inline int fs_rename_at(int olddir, const char *old, int newdir, const char *new)
{
    return renameat(olddir, old, newdir, new);
}

/* Create one directory, returning -1/errno if it exists or its parent is missing. */
int fs_mkdir(const char *path, mode_t mode);

/* os.MkdirAll without its final is-a-directory check: makes path and each missing parent with
 * mode less the umask, accepting any that exist. path is borrowed: each '/' is cut and put
 * back in turn. Returns 0, or -1 with errno set and, when failed is not NULL, *failed the
 * length of the prefix whose mkdir failed. */
int fs_mkdir_all(char *path, mode_t mode, size_t *failed);

/* paths.MkStateDir: fs_mkdir_all(dir, 0700), then a directory named "tailscale" that another
 * user could enter is made 0700. Returns 0, -1 as fs_mkdir_all, or -2 with errno set when the
 * directory cannot be made private. */
int fs_make_state_dir(char *dir, size_t *failed);
#endif

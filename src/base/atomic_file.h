/* Atomically replace a small state or certificate file in its own directory. */
#ifndef SUBSCALE_ATOMIC_FILE_H
#define SUBSCALE_ATOMIC_FILE_H
#include <stddef.h>
#include <sys/types.h>

struct atomic_file {
    const char *name, *temporary;
    int dirfd, fd;
};

enum atomic_file_temp {
    ATOMIC_FILE_EXCLUSIVE,
    ATOMIC_FILE_REMOVE_STALE,
    ATOMIC_FILE_MKSTEMP
};

/* Both paths and dirfd are borrowed through commit or abort. Begin returns a writable fd
 * with mode less the umask, or -1/errno. MKSTEMP requires AT_FDCWD and a writable template
 * ending in XXXXXX, and applies mode exactly. REMOVE_STALE unlinks temporary before opening. */
int atomic_file_begin(struct atomic_file *f, int dirfd, const char *name, char *temporary,
                      mode_t mode, enum atomic_file_temp kind);
/* Finish a successful begin once. Commit returns 0 or -1/errno. Abort preserves errno. */
int atomic_file_commit(struct atomic_file *f);
void atomic_file_abort(struct atomic_file *f);

/* Temporary paths are capped at 1024 bytes. Returns 0 or -1/errno; preserves
 * the old file on failure and applies mode independently of the umask. */
int atomic_file_write(const char *path, const void *data, size_t len, mode_t mode);
#endif

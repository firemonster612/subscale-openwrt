/* Bound duplicate finalization reads so uploads cannot monopolize the event loop. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "taildrop/taildrop.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static size_t read_bytes;
ssize_t __real_pread(int fd, void *buffer, size_t len, off_t offset);
ssize_t __wrap_pread(int fd, void *buffer, size_t len, off_t offset)
{
    ssize_t n = __real_pread(fd, buffer, len, offset);
    if (n > 0)
        read_bytes += (size_t)n;
    return n;
}
WRAP_STUB(pread);
ssize_t read(int fd, void *buffer, size_t len)
{
    ssize_t n = syscall(SYS_read, fd, buffer, len);
    if (n > 0)
        read_bytes += (size_t)n;
    return n;
}
static void sparse(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0600);
    CHECK(fd >= 0 && !ftruncate(fd, 1024 * 1024));
    close(fd);
}
static void write_megabyte(struct taildrop_upload *u)
{
    const uint8_t zeros[TAILDROP_BUFFER_SIZE] = {0};
    for (size_t off = 0; off < 1024 * 1024; off += sizeof zeros)
        CHECK(!taildrop_write(u, zeros, sizeof zeros));
}
static void finish(struct taildrop_upload *u)
{
    enum taildrop_result rc;
    unsigned turns = 0;
    do {
        read_bytes = 0;
        rc = taildrop_finish(u);
        CHECK(read_bytes <= 65536 && ++turns < 100);
    } while (rc == TAILDROP_PENDING);
    CHECK(!rc);
}
int main(void)
{
    char dir[768], path[1024];
    scratch_dir(dir, sizeof dir, "taildrop-compare");
    taildrop_init(dir, "");
    taildrop_reconfig(1, "one@example.com");
    struct taildrop_upload *u;
    CHECK(!taildrop_begin(&u, "n2", "big", 0, -1));
    write_megabyte(u);
    fmt(path, sizeof path, "%s/files/one-example.com-uid-1/big", dir);
    sparse(path);
    read_bytes = 0;
    enum taildrop_result rc = taildrop_finish(u);
    CHECK(rc == TAILDROP_PENDING && read_bytes <= 65536);
    /* Mid-comparison the upload is no longer writing, so it refuses more bytes. */
    CHECK(taildrop_write(u, (const uint8_t *)"x", 1) == TAILDROP_IO);
    finish(u);
    char cursor[TAILDROP_NAME_SIZE] = "", error[TAILDROP_ERROR_SIZE];
    int fd;
    int64_t size;
    CHECK(taildrop_list(cursor, &size) == TAILDROP_LIST_ENTRY && !strcmp(cursor, "big"));
    CHECK(size == 1024 * 1024 && taildrop_list(cursor, &size) == TAILDROP_LIST_END);
    CHECK(taildrop_partial("n2", "big", &fd) == TAILDROP_NOT_FOUND);
    CHECK(!taildrop_begin(&u, "n2", "big", 0, -1));
    write_megabyte(u);
    CHECK(taildrop_finish(u) == TAILDROP_PENDING);
    CHECK(!taildrop_delete("big", error));
    finish(u);
    CHECK(!taildrop_open("big", &fd, &size, error) && fd >= 0 && size == 1024 * 1024);
    close(fd);
    CHECK(!taildrop_delete("big", error));
    taildrop_reconfig(0, "");
    fmt(path, sizeof path, "%s/files/one-example.com-uid-1", dir);
    CHECK(!rmdir(path));
    fmt(path, sizeof path, "%s/files", dir);
    CHECK(!rmdir(path) && !rmdir(dir));
    return 0;
}

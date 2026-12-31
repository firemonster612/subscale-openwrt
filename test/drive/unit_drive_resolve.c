/* Check that NFC resolution limits only the resolved path's length, as Go's normfs does. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "drive/drive_internal.h"
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define COMPOSED "\xc3\x85"    /* U+00C5, two bytes. */
#define DECOMPOSED "A\xcc\x8a" /* U+0041 U+030A, three bytes. */

/* The first component grows by a byte and the last shrinks by one, so the request and its
 * resolution are both 4,095 bytes but the old in-place rewrite briefly needed 4,096. */
static void fitting_path_after_growth(void)
{
    char root[SCRATCH_PATH_MAX], disk[DRIVE_DISK_CAP], request[DRIVE_DISK_CAP];
    scratch_dir(root, sizeof root, "drive-resolve");
    size_t prefix = strlen(root);
    memcpy(disk, root, prefix + 1);
    memcpy(request, root, prefix + 1);

    disk[prefix] = request[prefix] = '/';
    memcpy(disk + prefix + 1, DECOMPOSED, sizeof DECOMPOSED);
    memcpy(request + prefix + 1, COMPOSED, sizeof COMPOSED);
    CHECK(!mkdir(disk, 0755));
    size_t disk_at = prefix + 1 + strlen(DECOMPOSED), request_at = prefix + 1 + strlen(COMPOSED);

    /* ASCII directories fill the path to its limit, in names of at most NAME_MAX bytes. */
    size_t remaining = DRIVE_DISK_CAP - 1 - request_at - 1 - strlen(DECOMPOSED);
    while (remaining) {
        size_t n = remaining > NAME_MAX ? 200 : remaining - 1;
        disk[disk_at++] = request[request_at++] = '/';
        memset(disk + disk_at, 'f', n);
        memset(request + request_at, 'f', n);
        disk_at += n;
        request_at += n;
        disk[disk_at] = request[request_at] = 0;
        remaining -= 1 + n;
        CHECK(!mkdir(disk, 0755));
    }
    disk[disk_at] = request[request_at] = '/';
    memcpy(disk + disk_at + 1, COMPOSED, sizeof COMPOSED);
    memcpy(request + request_at + 1, DECOMPOSED, sizeof DECOMPOSED);
    CHECK(strlen(request) == DRIVE_DISK_CAP - 1 && strlen(disk) == DRIVE_DISK_CAP - 1);
    int fd = open(disk, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    CHECK(!close(fd));

    drive_resolve_path(AT_FDCWD, request, prefix, DRIVE_DISK_CAP);
    CHECK(!strcmp(request, disk));
    /* The tree is deeper than scratch_remove's nftw descriptor limit, so remove it bottom up. */
    CHECK(!unlink(disk));
    *strrchr(disk, '/') = 0;
    while (disk[prefix]) {
        CHECK(!rmdir(disk));
        *strrchr(disk, '/') = 0;
    }
    CHECK(!rmdir(disk));
}

int main(void)
{
    fitting_path_after_growth();
    return 0;
}

/* The log ID file is saved in $STATE_DIRECTORY, made 0750 with its parents, and a logs
 * directory that is not a directory leaves the reference's Save error in the note. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "logtail/logtail_internal.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    char dir[128], logs[160], path[200], note[512], want[512];
    scratch_dir(dir, sizeof dir, "logtail-id");
    CHECK(!unsetenv("TS_LOGS_DIR"));
    mode_t mask = umask(0);
    umask(mask);

    fmt(logs, sizeof logs, "%s/a/b", dir);
    CHECK(!setenv("STATE_DIRECTORY", logs, 1));
    struct logtail_id id, again;
    logtail_id_load(&id, note, sizeof note);
    fmt(path, sizeof path, "%s/tailscaled.log.conf", logs);
    fmt(want, sizeof want, "logpolicy.Config.Validate for %s: config is nil", path);
    CHECK_STR(note, want);
    logtail_id_load(&again, note, sizeof note);
    CHECK(!*note && !strcmp(id.private_hex, again.private_hex));
    struct stat st;
    CHECK(!stat(path, &st) && (st.st_mode & 0777) == 0600 && !unlink(path));
    CHECK(!stat(logs, &st) && (st.st_mode & 0777) == (0750 & ~mask) && !rmdir(logs));
    fmt(logs, sizeof logs, "%s/a", dir);
    CHECK(!stat(logs, &st) && (st.st_mode & 0777) == (0750 & ~mask) && !rmdir(logs));

    fmt(logs, sizeof logs, "%s/file", dir);
    int fd = open(logs, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && !close(fd));
    CHECK(!setenv("STATE_DIRECTORY", logs, 1));
    logtail_id_load(&id, note, sizeof note);
    fmt(path, sizeof path, "%s/tailscaled.log.conf", logs);
    fmt(want, sizeof want,
        "logpolicy.Config.Validate for %s: config is nil\n"
        "logpolicy.Config.Save for %s: file exists",
        path, path);
    CHECK_STR(note, want);
    CHECK(!unlink(logs) && !rmdir(dir));
    return 0;
}

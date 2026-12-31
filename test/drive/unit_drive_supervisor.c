/* Exercise the daemon's sudo, su and unprivileged self selection through exec. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "../support/wrap.h"
#include "base/loop.h"
#include "base/proc.h"
#include "drive/drive_launch.h"
#include "drive/drive_supervisor.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static struct {
    const char *method;
    uid_t uid;
    unsigned calls;
} selection;

uid_t __wrap_getuid(void)
{
    if (!selection.uid)
        loop_stop();
    return selection.uid;
}
WRAP_STUB(getuid);

uid_t __wrap_geteuid(void)
{
    return selection.uid;
}
WRAP_STUB(geteuid);

static int same(const char *a, const char *b)
{
    return !strcmp(a, b);
}

static int probe_status(pid_t *pid, int status)
{
    *pid = fork();
    CHECK(*pid >= 0);
    if (!*pid)
        _exit(status);
    return 0;
}

int __wrap_proc_spawn_group(const char *path, const char *const argv[], int out, int err,
                            char *const env[], pid_t *pid)
{
    (void)out;
    (void)err;
    CHECK(*path == '/');
    CHECK(!strncmp(env[0], "PATH=", 5));
    CHECK_STR(env[1], "LANG=C");
    if (*argv[0] != '/')
        CHECK(env[2] == NULL);
    const char *program = strrchr(path, '/') + 1;
    unsigned call = selection.calls++;
    if (call == 0) {
        CHECK_STR(program, "sudo");
        CHECK_STR(argv[1], "-n");
        CHECK_STR(argv[2], "-u");
        CHECK_STR(argv[3], "alice");
        CHECK_STR(argv[6], "-h");
        CHECK(argv[7] == NULL);
        return probe_status(pid, !same(selection.method, "sudo"));
    }
    if (call == 1 && !same(selection.method, "sudo")) {
        CHECK_STR(program, "su");
        CHECK_STR(argv[1], "-c");
        CHECK_STR(argv[2], "true");
        CHECK_STR(argv[4], "alice");
        return probe_status(pid, !same(selection.method, "su"));
    }
    if (same(selection.method, "su")) {
        CHECK_STR(program, "su");
        CHECK_STR(argv[1], "-c");
        CHECK(strstr(argv[2], " 'serve-taildrive' 'docs' '/a'\"'\"'b \\c' 'other' '/d'"));
        CHECK_STR(argv[4], "alice");
    } else {
        unsigned first = same(selection.method, "sudo") ? 6 : 1;
        CHECK(same(selection.method, "sudo") ? same(program, "sudo") : *path == '/');
        CHECK_STR(argv[first], "serve-taildrive");
        CHECK_STR(argv[first + 1], "docs");
        CHECK_STR(argv[first + 2], "/a'b \\c");
        CHECK_STR(argv[first + 3], "other");
        CHECK_STR(argv[first + 4], "/d");
        CHECK(argv[first + 5] == NULL);
    }
    loop_stop();
    return probe_status(pid, 0);
}
WRAP_STUB(proc_spawn_group);

static void timeout(struct loop_timer *timer)
{
    (void)timer;
    CHECK(0 && "Taildrive launcher did not select a command");
}

static void check_method(const char *method, uid_t uid, unsigned calls)
{
    selection.method = method;
    selection.uid = uid;
    selection.calls = 0;
    struct loop_timer limit = {.cb = timeout};
    loop_timer_set(&limit, 5000);
    drive_supervisor_set_shares("[{\"name\":\"docs\",\"path\":\"/a'b \\\\c\",\"who\":\"alice\"},"
                                "{\"name\":\"other\",\"path\":\"/d\",\"who\":\"alice\"}]");
    CHECK(!loop_run());
    drive_supervisor_set_shares(NULL);
    loop_timer_stop(&limit);
    CHECK_INT(selection.calls, calls);
}

static void check_relative_helper(const char *directory)
{
    int cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(cwd >= 0 && !chdir(directory));
    char path[SCRATCH_PATH_MAX + sizeof ".:"];
    CHECK(fmt(path, sizeof path, ".:%s", directory) < sizeof path);
    CHECK(!setenv("PATH", path, 1));
    const char *args[] = {"/bin/true", NULL};
    pid_t pid;
    CHECK_INT(drive_launch(DRIVE_SUDO, "alice", args, -1, &pid), EACCES);
    CHECK(!fchdir(cwd));
    close(cwd);
    CHECK(!setenv("PATH", directory, 1));
}

static void check_startup_reader(void)
{
    static const char endpoint[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|127.0.0.1:65535";
    char line[sizeof endpoint];
    uint8_t used = 0;
    int fds[2];
    CHECK(!pipe2(fds, O_NONBLOCK | O_CLOEXEC));
    CHECK(!write_all(fds[1], endpoint, sizeof endpoint - 1));
    CHECK_INT(drive_launch_read_endpoint(fds[0], line, sizeof line, &used), 0);
    CHECK_INT(drive_launch_read_endpoint(fds[0], line, sizeof line, &used), 0);
    CHECK(!write_all(fds[1], "\n", 1));
    CHECK_INT(drive_launch_read_endpoint(fds[0], line, sizeof line, &used), 1);
    CHECK_STR(line, endpoint);
    used = 0;
    char oversized[sizeof line + 1];
    memset(oversized, '0', sizeof oversized);
    CHECK(!write_all(fds[1], oversized, sizeof oversized));
    CHECK_INT(drive_launch_read_endpoint(fds[0], line, sizeof line, &used), -1);
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    char directory[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX];
    scratch_dir(directory, sizeof directory, "taildrive-helpers");
    CHECK(fmt(path, sizeof path, "%s/sudo", directory) < sizeof path);
    CHECK(!symlink("/bin/true", path));
    CHECK(fmt(path, sizeof path, "%s/su", directory) < sizeof path);
    CHECK(!symlink("/bin/true", path));
    check_relative_helper(directory);
    check_startup_reader();
    CHECK(!loop_init());
    check_method("sudo", 0, 2);
    check_method("su", 0, 3);
    check_method("self", 1000, 3);
    check_method("reject", 0, 2);
    scratch_remove(directory);
    return 0;
}

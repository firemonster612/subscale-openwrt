/* Daemon startup errors for oversize state paths and a live Unix socket. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "app/daemon.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/sock.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void expect_startup_failure(int argc, char **argv)
{
    int stderr_copy = dup(STDERR_FILENO);
    int log = open("stderr", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(stderr_copy >= 0 && log >= 0 && dup2(log, STDERR_FILENO) == STDERR_FILENO);
    CHECK(close(log) == 0);
    int status = daemon_main(argc, argv);
    CHECK(dup2(stderr_copy, STDERR_FILENO) == STDERR_FILENO && close(stderr_copy) == 0);

    CHECK(status == 1);
}

static void check_path(const char *flag, const char *value, const char *path)
{
    char opt[320];
    CHECK(fmt(opt, sizeof opt, "--%s=%s", flag, value) < sizeof opt);
    char *argv[] = {"tailscaled", opt, "--tun=userspace-networking", "--config=missing",
                    "--socket=missing/sock"};

    expect_startup_failure(sizeof argv / sizeof argv[0], argv);

    char truncated[256];
    fmt_copy(truncated, sizeof truncated, path);
    CHECK(access(truncated, F_OK) == -1 && errno == ENOENT);
    char expected[400];
    CHECK(fmt(expected, sizeof expected, "state path too long (limit 255 bytes): %s\n", path) <
          sizeof expected);
    scratch_check_file("stderr", expected);
}

static void live_socket(void)
{
    int listener = sock_unix_listen("live.sock");
    CHECK(listener >= 0);
    char *argv[] = {"tailscaled", "--state=mem:", "--tun=userspace-networking", "--port=0",
                    "--socket=live.sock"};
    expect_startup_failure(sizeof argv / sizeof argv[0], argv);
    char log[8192];
    read_file("stderr", log, sizeof log);
    CHECK(strstr(log, "safesocket.Listen: live.sock: address already in use\n"));
    close(listener);
}

int main(void)
{
    char dir[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "daemon-state-path");
    CHECK(chdir(dir) == 0);
    CHECK(setenv("TS_NO_LOGS_NO_SUPPORT", "true", 1) == 0);
    CHECK(setenv("TS_LOGS_DIR", ".", 1) == 0);

    // A 300-byte pathname with two valid filesystem components.
    char path[301];
    memset(path, 's', sizeof path - 1);
    path[100] = path[300] = 0;
    CHECK(mkdir(path, 0700) == 0);
    path[100] = '/';
    check_path("state", path, path);

    // Appending the state filename takes this path to the first rejected length.
    char statedir[240];
    memset(statedir, 'd', sizeof statedir - 1);
    statedir[sizeof statedir - 1] = 0;
    CHECK(mkdir(statedir, 0700) == 0);
    CHECK(fmt(path, sizeof path, "%s/tailscaled.state", statedir) == 256);
    check_path("statedir", statedir, path);

    if (UTS_HAS_NETSTACK)
        live_socket();

    CHECK(chdir("/") == 0);
    scratch_remove(dir);
    return 0;
}

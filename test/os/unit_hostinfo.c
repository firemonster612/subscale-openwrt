/* Hostinfo uses the process's first distro snapshot. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/wrap.h"
#include "os/hostinfo.h"
#include "proto/json_write.h"
#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned releases;
static int openwrt;

int __wrap_access(const char *path, int mode)
{
    (void)mode;
    return openwrt && !strcmp(path, "/etc/openwrt_version") ? 0 : -1;
}
WRAP_STUB(access);

int __wrap_open(const char *path, int flags, ...)
{
    (void)flags;
    const char *release;
    if (openwrt && !strcmp(path, "/etc/openwrt_release"))
        release = "DISTRIB_RELEASE='24.10.2'\nVERSION_ID=wrong\n";
    else if (!strcmp(path, "/etc/os-release"))
        release = releases++ ? "ID=changed\n" : "ID=original\n";
    else
        return -1;
    int fds[2];
    CHECK(pipe(fds) == 0);
    CHECK(write(fds[1], release, strlen(release)) == (ssize_t)strlen(release));
    close(fds[1]);
    return fds[0];
}
WRAP_STUB(open);

static void check_hostinfo(const char *want)
{
    char json[1024];
    struct json_w w;
    json_w_init(&w, json, sizeof json - 1);
    hostinfo_write(&w);
    CHECK(!w.overflow);
    json[w.len] = 0;
    CHECK_ROW(want, strstr(json, want));
}

int main(void)
{
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        openwrt = 1;
        check_hostinfo("\"Distro\":\"openwrt\",\"DistroVersion\":\"24.10.2\"");
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    check_hostinfo("\"Distro\":\"original\"");
    check_hostinfo("\"Distro\":\"original\"");
    CHECK(releases == 1);
    return 0;
}

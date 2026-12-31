/* The CLI and LocalAPI use the Linux abstract namespace for --socket=@name. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/sock.h"
#include "cli/cli.h"
#include "localapi/localapi.h"
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void child_done(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    int status = loop_child_reap_watch(child, NULL);
    (void)child;
    CHECK(status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    loop_stop();
}
static void cli_status(const char *name)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char flag[128];
        CHECK(fmt(flag, sizeof flag, "--socket=%s", name) < sizeof flag);
        char *argv[] = {"tailscale", flag, "status", "--json"};
        _exit(cli_main(4, argv));
    }
    struct loop_child child = {0};
    loop_child_watch(&child, pid, child_done);
    alarm(10);
    CHECK(!loop_run());
    alarm(0);
}

int main(void)
{
    char dir[256];
    scratch_dir(dir, sizeof dir, "cli-socket");
    CHECK(chdir(dir) == 0);
    char name[SOCK_UNIX_PATH_MAX];
    size_t len = fmt(name, sizeof name, "@subscale-unit-%ld-", (long)getpid());
    CHECK(len < sizeof name);
    int sentinel = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(sentinel >= 0 && close(sentinel) == 0);
    CHECK(loop_init() == 0 && localapi_listen(name) == 0);
    int probe = sock_unix_connect(name);
    CHECK(probe >= 0 && sock_connect_result(probe) == 0);
    CHECK(close(probe) == 0);
    cli_status(name);
    localapi_close();
    struct stat st;
    CHECK(stat(name, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    CHECK(unlink(name) == 0 && chdir("/") == 0 && rmdir(dir) == 0);
    return 0;
}

/* The sudo admin check against a fake sudo on PATH: its arguments, its answers, its timeout
 * and stopping it. Runs on the real clock, because sudo is a child process. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "localapi/localapi_sudo.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char dir[64];
static int answer = -1; /* what done received, -1 before it ran */

static void done(struct localapi_sudo *s, int allowed)
{
    (void)s;
    answer = allowed;
}
static int answered(void)
{
    return answer >= 0;
}
/* Installs a sudo that records its arguments and then runs body. */
static void fake_sudo(const char *body)
{
    char path[96], script[256];
    fmt(path, sizeof path, "%s/sudo", dir);
    fmt(script, sizeof script, "#!/bin/sh\necho \"$@\" > %s/args\n%s\n", dir, body);
    write_file(path, script);
    CHECK(!chmod(path, 0755));
    answer = -1;
}
static int check(const char *user)
{
    static struct localapi_sudo s;
    CHECK(!localapi_sudo_start(&s, user, done));
    loop_drive_until(answered, 5000);
    return answer;
}

static void exit_zero_allows_with_the_reference_arguments(void)
{
    fake_sudo("exit 0");
    CHECK_INT(check("alice"), 1);
    char path[96], args[128] = "";
    fmt(path, sizeof path, "%s/args", dir);
    read_file(path, args, sizeof args);
    CHECK_STR(args, "--other-user=alice --list tailscale\n");
}
static void other_exit_denies(void)
{
    fake_sudo("exit 1");
    CHECK_INT(check("alice"), 0);
}
static void signal_denies(void)
{
    fake_sudo("kill -9 $$");
    CHECK_INT(check("alice"), 0);
}
static void three_seconds_without_an_answer_denies(void)
{
    fake_sudo("PATH=/usr/bin:/bin exec sleep 30");
    uint64_t start = loop_now();
    CHECK_INT(check("alice"), 0);
    CHECK(loop_now() - start >= 3000 && loop_now() - start < 5000);
}
static void stop_reaps_without_an_answer(void)
{
    fake_sudo("PATH=/usr/bin:/bin exec sleep 30");
    struct localapi_sudo s;
    CHECK(!localapi_sudo_start(&s, "alice", done));
    pid_t pid = loop_child_pid(&s.child);
    localapi_sudo_stop(&s);
    loop_drive(50);
    CHECK_INT(answer, -1);
    CHECK(waitpid(pid, NULL, WNOHANG) < 0 && errno == ECHILD);
}
static void missing_sudo_fails_to_start(void)
{
    char path[96];
    fmt(path, sizeof path, "%s/sudo", dir);
    CHECK(!unlink(path));
    struct localapi_sudo s;
    CHECK_INT(localapi_sudo_start(&s, "alice", done), -1);
}

int main(void)
{
    CHECK(loop_init() == 0);
    scratch_dir(dir, sizeof dir, "localapi-sudo");
    CHECK(!setenv("PATH", dir, 1));
    exit_zero_allows_with_the_reference_arguments();
    other_exit_denies();
    signal_denies();
    three_seconds_without_an_answer_denies();
    stop_reaps_without_an_answer();
    missing_sudo_fails_to_start();
    scratch_remove(dir);
    return 0;
}

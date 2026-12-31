/* Check the SSH warning through preference validation and the getenforce command. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "prefs/ipn_prefs.h"
#include <stdlib.h>
#include <sys/stat.h>

static int enforcing(void)
{
    return !!(health_visible() & HEALTH_BIT(SSH_SELINUX));
}

static int permissive(void)
{
    return !enforcing();
}

int main(void)
{
    CHECK(!loop_init());
    char dir[SCRATCH_PATH_MAX], command[SCRATCH_PATH_MAX];
    scratch_dir(dir, sizeof dir, "ssh-selinux");
    CHECK(fmt(command, sizeof command, "%s/getenforce", dir) < sizeof command);
    CHECK(!setenv("PATH", dir, 1));
    CHECK(!setenv("NOTIFY_SOCKET", "inherited", 1));
    write_file(command, "#!/bin/sh\n[ -z \"$NOTIFY_SOCKET\" ] && echo '\tEnforcing '\nexit 1\n");
    CHECK(!chmod(command, 0700));

    struct ipn_prefs prefs = {.run_ssh = 1};
    CHECK(!ipn_check_prefs(&prefs));
    CHECK(permissive());
    loop_drive_until(enforcing, 1000);
    write_file(command, "#!/bin/sh\necho Permissive\n");
    CHECK(!ipn_check_prefs(&prefs));
    CHECK(enforcing());
    loop_drive_until(permissive, 1000);
    scratch_remove(dir);
    return 0;
}

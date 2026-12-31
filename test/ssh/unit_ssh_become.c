/* A session child that drops to the user is not dumpable, so the user cannot trace the daemon
 * memory it still holds before exec, whatever fs.suid_dumpable says. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "ssh/ssh_internal.h"
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    if (geteuid())
        return 0; /* dropping privileges needs root */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        static struct ssh_grant g = {.uid = 65534, .gid = 65534};
        _exit(ssh_become(&g) || getuid() != 65534 || prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL));
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    return 0;
}

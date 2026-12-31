/* Open an HTTP URL through the Linux desktop, as the reference's webbrowser package does. */
#define _POSIX_C_SOURCE 200809L
#include "cli/cli_webbrowser.h"
#include "base/loop_child.h"
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

static int set(const char *name)
{
    const char *value = getenv(name);
    return value && *value;
}

void cli_open_browser(const char *url)
{
    if (!set("DISPLAY") || set("SSH_CLIENT") || set("SSH_TTY"))
        return;
    pid_t child = fork();
    if (child != 0) {
        if (child > 0)
            loop_child_reap(child);
        return;
    }
    if (fork() != 0)
        _exit(0);
    execl("/bin/sh", "sh", "-c", "exec xdg-open \"$1\" </dev/null >/dev/null 2>&1",
          "tailscale status", url, (char *)NULL);
    _exit(1);
}

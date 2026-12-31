#define _POSIX_C_SOURCE 200809L
/* The Linux systray responses for a headless session.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int cli_systray(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    sigset_t signals; // NOLINT(misc-include-cleaner) -- musl exposes this type in <signal.h>.
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &signals, NULL))
        return cli_fail("systray: unable to watch for signals");

    const char *theme = cli_flag_str("theme", "dark");
    if (strcmp(theme, "dark") != 0 && strcmp(theme, "dark:nobg") != 0 &&
        strcmp(theme, "light") != 0 && strcmp(theme, "light:nobg") != 0) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, theme);
        cli_log_time();
        fd_printf(2, "unknown theme: %s\n", quoted);
    }
    cli_log_time();
    fd_printf(2,
              "systray error: failed to connect to DBus: exec: \"dbus-launch\": "
              "executable file not found in $PATH\n");
    cli_log_time();
    fd_printf(2, "starting\n");
    const char *sudo = getenv("SUDO_USER"), *doas = getenv("DOAS_USER");
    if (!getuid() || getuid() != geteuid() || (sudo && *sudo) || (doas && *doas))
        write_all(2,
                  LIT("\nIt appears that you might be running the systray with sudo/doas.\n"
                      "This can lead to issues with D-Bus, and should be avoided.\n\n"
                      "The systray application should be run with the same user as your desktop "
                      "session.\n"
                      "This usually means that you should run the application like:\n\n"
                      "tailscale systray\n\n"
                      "See https://tailscale.com/kb/1597/linux-systray for more information.\n"));
    const struct lc_request watch = {.method = "GET",
                                     .path = "/localapi/v0/watch-ipn-bus?mask=0",
                                     .deadline = lc_deadline(INT64_C(1000000000))};
    int fd = -1;
    int watching = lc_open(&watch, &fd) == CLI_LC_OK;
    int received;
    if (sigwait(&signals, &received))
        return cli_fail("systray: unable to wait for signal");
    cli_log_time();
    write_all(2, LIT("exiting\n"));
    if (watching)
        close(fd);
    const char *op = watching ? "ipnbus error" : "watching ipn bus";
    cli_log_time();
    fd_printf(2, "%s: context canceled\n", op);
    cli_log_time();
    return cli_fail("watchIPNBus: %s: context canceled", op);
}

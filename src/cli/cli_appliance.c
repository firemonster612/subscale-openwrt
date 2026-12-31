/* Appliance CLI preflight on a Linux host without a target disk or Proxmox.
 * After Tailscale v1.104.7. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_quote.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int cli_flash_appliance(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_fail("unknown arguments");
    if (geteuid())
        return cli_fail("writing to a raw block device requires root; re-run with sudo");
    const char *disk = cli_flag_str("disk", "");
    if (!*disk)
        return cli_fail("on Linux, pass --disk=/dev/sdX (auto-discovery is macOS-only)");
    if (strncmp(disk, LIT("/dev/")) != 0) {
        char quoted[512];
        flag_quote(quoted, sizeof quoted, disk);
        return cli_fail("disk path %s must start with /dev/", quoted);
    }
    struct stat st;
    if (stat(disk, &st))
        return cli_fail("stat %s: stat %s: %s", disk, disk, go_errno_text(errno));
    if (!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode))
        return cli_fail("%s is not a device file", disk);
    return cli_fail("feature not included in this build");
}

int cli_pve_appliance(int argc, char **argv)
{
    (void)argv;
    if (argc)
        return cli_fail("unknown arguments");
    struct stat st;
    if (stat("/etc/pve", &st) || !S_ISDIR(st.st_mode))
        return cli_fail("/etc/pve is not a directory: run this on a Proxmox VE host");
    return cli_fail("`qm` not found in $PATH: run this on the Proxmox VE host");
}

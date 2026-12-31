/* Print the pinned docs for the root, licenses and completion scripts. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli.h"
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_help.h"

int cli_root(int argc, char **argv)
{
    if (cli_flag_bool("json-docs", 0)) {
        cli_json_docs();
        return 0;
    }
    if (argc)
        return cli_fail("tailscale: unknown subcommand: %s", argv[0]);
    return cli_usage(argc, argv);
}
int cli_licenses(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    cli_catalog_licenses();
    return 0;
}
#ifndef UTS_OMIT_COMPLETION_SCRIPTS
static int completion(const char *shell)
{
    return cli_catalog_script(shell, cli_flag_bool("descs", 1), cli_flag_bool("flags", 1));
}
int cli_completion_bash(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return completion("bash");
}
int cli_completion_zsh(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return completion("zsh");
}
int cli_completion_fish(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return completion("fish");
}
int cli_completion_powershell(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return completion("powershell");
}
#endif

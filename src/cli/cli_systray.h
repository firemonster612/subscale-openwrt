/* Run the Linux tray, or print the reference's omitted-build notice. */
#ifndef SUBSCALE_CLI_SYSTRAY_H
#define SUBSCALE_CLI_SYSTRAY_H
#include "cli/cli_frame.h"
#ifndef UTS_OMIT_SYSTRAY
cli_handler cli_systray;
#else
#include "base/lit.h"
#include "cli/cli_out.h"
static inline int cli_systray(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    cli_out(LIT(
        "The Tailscale systray app is not included in this client build.\n"
        "To run it manually, see https://github.com/tailscale/tailscale/tree/main/cmd/systray\n"));
    return 0;
}
#endif
#endif

/* Tell whether a tailscaled process is running, for the CLI's LocalAPI startup wait. */
#ifndef SUBSCALE_CLI_CONNDIAG_H
#define SUBSCALE_CLI_CONNDIAG_H

#ifndef UTS_OMIT_CLICONNDIAG
/* safesocket's tailscaledProcExists: 1 when a process named tailscaled exists, else 0. */
int cli_tailscaled_exists(void);
#else
static inline int cli_tailscaled_exists(void)
{
    return 0;
}
#endif
#endif

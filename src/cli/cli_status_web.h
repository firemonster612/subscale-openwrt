/* The CLI's status page and TCP listener. UTS_NO_STATUS_WEB (the router profile) leaves
 * them out, and status --web then fails as it did before the page existed. */
#ifndef SUBSCALE_CLI_STATUS_WEB_H
#define SUBSCALE_CLI_STATUS_WEB_H

#ifndef UTS_NO_STATUS_WEB
#include <stddef.h>
struct cli_status;

/* Serves the page on --listen until interrupted, opening it in a browser unless --browser=false. */
int cli_status_web(void);
size_t cli_status_html(char *out, size_t cap, const struct cli_status *st);
#else
#include "cli/cli.h"
static inline int cli_status_web(void)
{
    return cli_fail("tailscale status --web is not supported");
}
#endif
#endif

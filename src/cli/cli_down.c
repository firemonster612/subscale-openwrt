/* tailscale down and logout: the commands that take this node off the tailnet. */
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_prefs_edit.h"
#include "cli/cli_status.h"
#include "ipn/ipn_state.h"
#include <stddef.h>

int cli_down(int argc, char **argv)
{
    lc_set_reason(cli_flag_str("reason", ""));
    if (cli_reject_args(argc, argv))
        return 1;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return cli_fail("error fetching current status: %s", cli_error_text());
    if (st->state == IPN_STOPPED) {
        fd_printf(2, "Tailscale was already stopped.\n");
        return 0;
    }
    return cli_prefs_edit_stopped();
}

int cli_logout(int argc, char **argv)
{
    lc_set_reason(cli_flag_str("reason", ""));
    if (cli_reject_args(argc, argv))
        return 1;
    struct lc_response r;
    return lc_post("/localapi/v0/logout", NULL, 0, 204, &r);
}

/* Apply explicitly supplied settings without resetting other preferences. */
/* After Tailscale cmd/tailscale/cli/set.go, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_exit.h"
#include "cli/cli_frame.h"
#include "cli/cli_prefs.h"
#include "cli/cli_prefs_edit.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

static int exit_routes(struct ipn_prefs *edit, const struct ipn_prefs *cur, int advertise)
{
    ipn_prefs_copy(edit, cur, IPF_ADVERTISE_ROUTES);
    if (ipn_prefs_advertises_exit(cur) == advertise)
        return 0;
    if (ipn_prefs_set_advertise_exit(edit, advertise))
        return cli_fail("too many advertised routes");
    if (!ipn_prefs_count(edit, IPF_ADVERTISE_ROUTES)) { /* sent as null, not [] */
        struct ipn_prefs_list none;
        ipn_prefs_list_start(&none, edit, IPF_ADVERTISE_ROUTES);
        (void)ipn_prefs_list_finish(&none);
    }
    return 0;
}

/* calcAdvertiseRoutesForSet: --advertise-routes alone keeps the current exit
 * node routes, and --advertise-exit-node alone edits the current routes. */
static int build_set(struct ipn_prefs *edit, uint8_t *mask, struct cli_pref_input input,
                     const struct ipn_prefs *cur, const struct cli_status *st)
{
    uint8_t advertise = input.on[CLI_PREF_ADVERTISE_EXIT_NODE];
    int exit_only = advertise != OPT_UNSET && !input.text[CLI_PREF_ADVERTISE_ROUTES];
    if (input.text[CLI_PREF_ADVERTISE_ROUTES] && advertise == OPT_UNSET)
        input.on[CLI_PREF_ADVERTISE_EXIT_NODE] =
            ipn_prefs_advertises_exit(cur) ? OPT_TRUE : OPT_FALSE;
    if (cli_pref_build(edit, mask, &input, st, CLI_PREF_SET))
        return 1;
    if (!exit_only)
        return 0;
    return exit_routes(edit, cur, advertise == OPT_TRUE);
}

int cli_set(int argc, char **argv)
{
    struct cli_pref_input input;
    cli_pref_read(&input, CLI_PREF_SET);
    if (cli_reject_args(argc, argv))
        return 1;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return 1;
    struct ipn_prefs edit, cur;
    ipn_prefs_default(&edit, IPN_ROUTES_STAGED);
    ipn_prefs_mask mask = {0};
    if (cli_pref_fetch(&cur) || build_set(&edit, mask, input, &cur, st))
        return 1;
    int any = 0;
    for (size_t i = 0; i < sizeof mask; i++)
        any |= mask[i];
    if (!any) {
        return cli_usage(0, NULL);
    }
    struct ipn_prefs *merged = &cur; /* the edit applied over cur, in cur's own route slot */
    ipn_prefs_apply(merged, &edit, mask);
    if (edit.app_connector.advertise)
        cli_warn_on_advertise_routes(&edit);
    cli_warn_snat(merged);
    if (cli_pref_check(merged) || cli_prefs_edit(&edit, mask))
        return 1;
    if (edit.run_web_client && st->nips) {
        char ip[NETADDR_TEXT_MAX];
        (void)netaddr_format(&st->ips[0], ip, sizeof ip);
        fd_printf_stdout("\nWeb interface now running at %s:5252\n", ip);
    }
    return 0;
}

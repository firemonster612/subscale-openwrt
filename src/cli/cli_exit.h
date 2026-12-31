/* up's and set's exit node and route flags, after prefsFromUpArgs (cli_exit.c). */
#ifndef SUBSCALE_CLI_EXIT_H
#define SUBSCALE_CLI_EXIT_H
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"

struct cli_route_flags {
    const char *exit_node, *advertise_routes;
    int advertise_exit;
};
/* The flags into p's exit node and AdvertiseRoutes. */
int cli_route_prefs(struct ipn_prefs *p, const struct cli_route_flags *f,
                    const struct cli_status *st);
/* The warning that p turns off SNAT on an exit node's traffic. */
void cli_warn_snat(const struct ipn_prefs *p);
/* warnOnAdvertiseRoutes: the daemon's forwarding warnings, when p advertises routes. */
void cli_warn_on_advertise_routes(const struct ipn_prefs *p);
#endif

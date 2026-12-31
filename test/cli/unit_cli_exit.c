/* Exit node and advertised route flags into Prefs (cli_route_prefs). */
#include "../prefs/routes_fixture.h"
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_exit.h"
#include "cli/cli_status.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <string.h>

static void full_routes(void)
{
    static char routes[IPN_ROUTES_JSON];
    size_t n = 0;
    unsigned i = 0;
    for (; i < IPN_MAX_ROUTES - 2; i++)
        n += fmt(routes + n, sizeof routes - n, "%s10.%u.%u.0/24", i ? "," : "", i / 256, i % 256);
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    struct cli_route_flags flags = {
        .exit_node = "", .advertise_routes = routes, .advertise_exit = 1};
    static struct cli_status status;
    CHECK(cli_route_prefs(&p, &flags, &status) == 0);
    CHECK(ipn_prefs_advertises_exit(&p));
    CHECK(ipn_prefs_count(&p, IPF_ADVERTISE_ROUTES) == IPN_MAX_ROUTES);
    fmt(routes + n, sizeof routes - n, ",10.%u.%u.0/24", i / 256, i % 256);
    CHECK(cli_route_prefs(&p, &flags, &status) == 1);
}

static void route_order_and_host_bits(void)
{
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    struct cli_route_flags flags = {.exit_node = "",
                                    .advertise_routes = "10.2.0.0/16,fd00::/8,10.0.0.0/8"};
    static struct cli_status status;
    CHECK(cli_route_prefs(&p, &flags, &status) == 0);
    CHECK_STR(routes_fixture_get(&p), "[\"10.0.0.0/8\",\"fd00::/8\",\"10.2.0.0/16\"]");
    flags.advertise_routes = "10.1.2.3/16";
    CHECK(cli_route_prefs(&p, &flags, &status) == 1);
}

static void exit_names(void)
{
    static struct cli_status st;
    struct ipn_prefs p;
    struct cli_route_flags f = {.exit_node = "NODE", .advertise_routes = ""};
    st.state = IPN_RUNNING;
    strcpy(st.magic_dns_suffix, "example.ts.net");
    st.npeers = 1;
    strcpy(st.peers[0].dns_name, "node.example.ts.net.");
    CHECK(netaddr_parse(&st.peers[0].ips[0], "fd7a:115c:a1e0::abcd") == 0);
    st.peers[0].nips = st.peers[0].exit_node_option = 1;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    CHECK(cli_route_prefs(&p, &f, &st) == 0);
    CHECK_STR(p.exit_node_ip, "fd7a:115c:a1e0::abcd");
    f.exit_node = "FD7A:115C:A1E0::ABCD";
    CHECK(cli_route_prefs(&p, &f, &st) == 0);
    f.exit_node = "fd7a:115c:a1e0::ffff";
    CHECK(cli_route_prefs(&p, &f, &st) == 1);
    CHECK(netaddr_parse(&st.ips[0], "fd7a:115c:a1e0::1") == 0);
    st.nips = 1;
    f.exit_node = "fd7a:115c:a1e0:0:0::1";
    CHECK(cli_route_prefs(&p, &f, &st) == 1);
    CHECK_STR(cli_error_text(),
              "cannot use fd7a:115c:a1e0::1 as an exit node as it is a local "
              "IP address to this machine; did you mean --advertise-exit-node?");
    st.nips = 0;
    f.exit_node = "auto:any";
    CHECK(cli_route_prefs(&p, &f, &st) == 0);
    CHECK_STR(p.auto_exit_node, "any");
}

int main(void)
{
    exit_names();
    full_routes();
    route_order_and_host_bits();
    return 0;
}

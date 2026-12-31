/* Argument failures through the CLI entry point, including stderr and exit code. */
#include "cli_child.h"
#include <string.h>

static void expect(int argc, char **argv, const char *error, int code)
{
    char out[512];
    CHECK(cli_run(argc, argv, CLI_STDERR, out, sizeof out) == code);
    CHECK_STR(out, error);
}
int main(void)
{
    char *whois[] = {"tailscale", "whois"};
    expect(2, whois, "missing argument, expected one peer\n", 1);
    char *whoami[] = {"tailscale", "whoami", "extra"};
    expect(3, whoami, "too many arguments, expected none\n", 1);
    char *wait[] = {"tailscale", "wait", "extra"};
    expect(3, wait, "unexpected arguments: [\"extra\"]\n", 1);
    char *service[] = {"tailscale", "service", "list", "extra"};
    expect(4, service, "usage: tailscale service list\n", 1);
    char *bare_service[] = {"tailscale", "service"};
    expect(
        2, bare_service,
        "Interact with Tailscale Services\n\nUSAGE\n  tailscale service\n\nThe 'tailscale service' "
        "command groups subcommands for Tailscale Services.\n\nA Tailscale Service is a virtual "
        "service with its own IP addresses. Which\nServices this node can reach is determined by "
        "the tailnet's ACLs. Use the 'list'\nsubcommand to see the Services currently available to "
        "this node.\n\nSUBCOMMANDS\n  list  List the Tailscale Services your node can access\n",
        0);
    return 0;
}

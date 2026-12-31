/* Expose runner detection to the Go oracle in a real network namespace. */
#include "base/fmt.h"
#include "os/netfilter.h"
#include "os/netfilter_state_internal.h"
#include "os/router.h"
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    int kind = netfilter_detect(argv[1], true);
    fd_printf(1, "%s\n", kind == NETFILTER_NFTABLES ? "nftables" : "iptables");
    fd_printf(2, "router_config=%zu\n", sizeof(struct router_config));
    fd_printf(2, "netfilter_state=%zu rule=%zu builder=%zu cursor=%zu\n",
              sizeof(struct netfilter_state), sizeof(struct netfilter_nft_rule),
              sizeof(struct netfilter_nft_builder), sizeof(struct netfilter_nft_cursor));
    return 0;
}

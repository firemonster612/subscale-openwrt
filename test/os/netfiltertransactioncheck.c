/* Exercise nftables failures through the firewall runner and router interface. */
#include "base/fmt.h"
#include "base/netlink.h"
#include "os/netfilter.h"
#include "os/netfilter_state_internal.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "command-timeout"))
        return netfilter_init("tailscale0", false) == ETIMEDOUT ? 0 : 1;
    if (!strcmp(argv[1], "iptables-warnings")) {
        netfilter_init("tailscale0", false);
        struct netfilter_prefs cfg = {
            .kind = "iptables", .mode = NETFILTER_NODIVERT, .stateful_filtering = true};
        return !!netfilter_set(&cfg, NULL, 0);
    }
    netfilter_init("tailscale0", true);
    netfilter_fw.nft = netfilter_fw.ipv6 = netfilter_fw.filter6 = netfilter_fw.nat6 = true;
    if (!strcmp(argv[1], "cleanup")) {
        netfilter_nft_cleanup();
        return 0;
    }
    int error;
    if (!strcmp(argv[1], "connmark"))
        error = netfilter_rules_connmark(OS_ADD);
    else if (!strcmp(argv[1], "stateful-add") || !strcmp(argv[1], "stateful-del")) {
        bool add = !strcmp(argv[1], "stateful-add");
        error = netfilter_nft_chains(AF_INET);
        if (!error)
            error = netfilter_nft_chains(AF_INET6);
        if (!error)
            error = netfilter_rules_base();
        for (enum netfilter_family f = NETFILTER_IPV4; f < NETFILTER_FAMILIES && !add && !error;
             f++)
            error = netfilter_rules_nft_rule_run(f, NFT_STATEFUL, NFT_INSERT, NULL);
        netfilter_nft_message(NFT_MSG_DELTABLE, NLM_F_ACK, AF_INET6, "filter");
        int fd;
        if (netlink_open_protocol(NETLINK_NETFILTER, &fd))
            return 2;
        if (!error)
            error = netfilter_nft_exchange(fd);
        close(fd);
        if (error) {
            fd_printf(2, "stateful fixture: %d\n", error);
            return 2;
        }

        struct netfilter_prefs cfg = {
            .mode = NETFILTER_ON, .kind = "nftables", .stateful_filtering = add};
        netfilter_fw.initialized = netfilter_fw.ready = true;
        netfilter_fw.connmark = NETFILTER_CONNMARK_ON;
        netfilter_fw.mode = NETFILTER_ON;
        memcpy(netfilter_fw.hint, "nftables", sizeof "nftables");
        netfilter_fw.installed.stateful[0] = netfilter_fw.installed.stateful[1] = !add;
        /* The reference runs only the stateful operation. A failed step no longer stops
         * netfilter_set before the CGNAT rules, so mark them in place to compare just it. */
        netfilter_fw.installed.cgnat[NFT_CHROME - NFT_CHROME] = true;
        netfilter_fw.installed.cgnat[NFT_CGNAT - NFT_CHROME] = true;
        error = netfilter_set(&cfg, NULL, 0);
    } else {
        /* Keep one runner alive across commands so failed transitions retain state. */
        struct netfilter_prefs cfg = {0};
        fmt_copy(cfg.kind, sizeof cfg.kind,
                 !strcmp(argv[1], "modes-iptables") ? "iptables" : "nftables");
        char mode;
        while (read(0, &mode, 1) == 1) {
            if (mode == 'p' || mode == 'q') {
                netfilter_ports(mode == 'p' ? 10000 : 10001, 0);
                continue;
            }
            if (mode < '0' || mode > '2')
                continue;
            cfg.mode = (enum netfilter_mode)(mode - '0');
            fd_printf(1, "%s\n", netfilter_set(&cfg, NULL, 0) ? "error" : "ok");
        }
        return 0;
    }
    fd_printf(1, "%s\n", error ? "error" : "ok");
    return 0;
}

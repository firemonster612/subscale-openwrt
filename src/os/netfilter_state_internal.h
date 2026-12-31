/* State and operations shared only within the firewall module. */
#ifndef SUBSCALE_NETFILTER_STATE_INTERNAL_H
#define SUBSCALE_NETFILTER_STATE_INTERNAL_H
#include "os/netfilter_nft_internal.h"
#include "os/os_change_internal.h"
#include "os/router.h"
#include <net/if.h>
/* The rules the current mode has reconciled, per family; cleared with the mode. */
struct netfilter_installed {
    uint16_t port[NETFILTER_FAMILIES];
    bool snat[NETFILTER_FAMILIES], stateful[NETFILTER_FAMILIES],
        cgnat[NFT_CGNAT_RETURN - NFT_CHROME + 1];
    struct netprefix addrs[2 * ROUTER_MAX_ADDRS];
    size_t naddrs;
};
/* The connmark rules: an iptables add that failed part way is ATTEMPTED and still removed. */
enum netfilter_connmark {
    NETFILTER_CONNMARK_OFF,
    NETFILTER_CONNMARK_ATTEMPTED,
    NETFILTER_CONNMARK_ON
};
struct netfilter_state {
    char tun[IF_NAMESIZE], hint[NETFILTER_KIND_MAX];
    bool nft, ipv6, tunnel6, initialized, ready, filter6, nat6, wait[NETFILTER_FAMILIES],
        check[NETFILTER_FAMILIES];
    enum netfilter_mode mode;
    enum netfilter_connmark connmark;
    uint16_t port[NETFILTER_FAMILIES]; /* magicsock's, wanted in every mode but off */
    struct netfilter_installed installed;
};
extern struct netfilter_state netfilter_fw;
/* Whether rules go through nftables rather than iptables. A build without iptables
 * (ts_omit_iptables) always uses nftables, so the iptables paths fold away. */
#ifdef UTS_OMIT_IPTABLES
#define NETFILTER_NFT true
#else
#define NETFILTER_NFT netfilter_fw.nft
#endif
struct output;
int netfilter_rules_ipt(enum netfilter_family f, const char *table, const char *op,
                        const char *chain, const char *const *args, struct output *output);
int netfilter_rules_clear(enum netfilter_family f, enum netfilter_chain chain);
/* Whether family f has the table chain lives in. */
bool netfilter_rules_available(enum netfilter_family f, enum netfilter_chain chain);
int netfilter_rules_nft_rule_run(enum netfilter_family f, enum netfilter_nft_kind kind,
                                 enum netfilter_nft_op op, const struct netprefix *addr);
/* OS_ADD creates or flushes Tailscale's chains; OS_DELETE flushes and deletes them. */
int netfilter_rules_all_chains(enum os_change change);
int netfilter_rules_hooks(enum os_change change);
int netfilter_rules_base(void);
int netfilter_rules_loopback(enum os_change change, const struct netprefix *p);
int netfilter_rules_connmark(enum os_change change);
int netfilter_rules_stateful(enum netfilter_family f, enum os_change change);
#define RUN(f, t, o, c, ...) netfilter_rules_ipt(f, t, o, c, ARGS(__VA_ARGS__), NULL)
/* RUN on Tailscale's chain c, in its table. */
#define RUN_IN(f, o, c, ...) \
    RUN(f, netfilter_chains[c].table, o, netfilter_chains[c].name, __VA_ARGS__)
#endif

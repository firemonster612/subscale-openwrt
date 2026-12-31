/* Process execution, Tailscale's chains and family indexes shared within the firewall module. */
#ifndef SUBSCALE_NETFILTER_INTERNAL_H
#define SUBSCALE_NETFILTER_INTERNAL_H
#include "base/netaddr.h"
#include "base/sock.h"
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
/* linuxfw's marks: packets forwarded for subnet routes carry the subnet mark under the
 * fwmark mask that SOCK_BYPASS_MARK shares. iptables takes them as text. */
enum {
    NETFILTER_SUBNET_MARK = 0x40000
};
/* Whole literals, which argument lists cannot mistake for a missing comma. */
#define NETFILTER_MASK_TEXT "0xff0000"
#define NETFILTER_MARK_TEXT "0x40000/0xff0000"
#define NETFILTER_UNMARKED_TEXT "0x0/0xff0000"
_Static_assert(SOCK_BYPASS_MASK == 0xff0000 && NETFILTER_SUBNET_MARK == 0x40000,
               "the NETFILTER_*_TEXT literals spell these numbers");
/* The source ranges the CGNAT rules drop or return: Tailscale's, and ChromeOS's VMs in it. */
static inline struct netprefix netfilter_cgnat_range(bool chromeos)
{
    static const struct netprefix cgnat = NETADDR_CGNAT_RANGE,
                                  chromeos_vms = NETADDR_CHROMEOS_VM_RANGE;
    return chromeos ? chromeos_vms : cgnat;
}
/* Tailscale's chains, each jumped to from the built-in chain parent in table. */
enum netfilter_chain {
    NETFILTER_INPUT,
    NETFILTER_FORWARD,
    NETFILTER_POSTROUTING,
    NETFILTER_CHAINS
};
struct netfilter_chain_info {
    const char *name, *parent, *table;
    unsigned char hook, priority; /* the parent's nf_tables hook and priority */
};
extern const struct netfilter_chain_info netfilter_chains[NETFILTER_CHAINS];
/* An address family as the index of the firewall's per-family state and tools. */
enum netfilter_family {
    NETFILTER_IPV4,
    NETFILTER_IPV6,
    NETFILTER_FAMILIES
};
/* The AF_INET or AF_INET6 value of family index f. */
static inline unsigned netfilter_family_af(enum netfilter_family f)
{
    return f == NETFILTER_IPV6 ? AF_INET6 : AF_INET;
}
/* iptables and ip6tables, indexed by family. */
extern const char *const netfilter_tools[NETFILTER_FAMILIES];
#define ARGS(...) \
    (const char *const[]) \
    { \
        __VA_ARGS__, NULL \
    }
/* Write go-iptables New's LookPath failure for tool to out. */
void netfilter_not_found(char *out, size_t cap, const char *tool);
/* Drain both output streams without retaining unbounded command output.
 * visit sees each line, truncated to 511 bytes. Return exit status or -errno. */
int netfilter_exec(const char *const *argv, void (*visit)(const char *, bool, void *), void *ctx);
#endif

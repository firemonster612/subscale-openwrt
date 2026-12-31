/* Linux firewall configuration, owned by the router. */
#ifndef SUBSCALE_NETFILTER_H
#define SUBSCALE_NETFILTER_H
#include "prefs/netfilter_mode.h"
#include <stddef.h>
#include <stdint.h>
struct netprefix;
enum {
    NETFILTER_KIND_MAX = 32
};
/* The firewall preferences. With netfilter off the flags have no kernel effect. */
struct netfilter_prefs {
    enum netfilter_mode mode;
    char kind[NETFILTER_KIND_MAX]; /* "iptables", "nftables", or "" for linuxfw's detection */
    uint8_t snat_subnet_routes, stateful_filtering, remove_cgnat_drop_rule;
};
enum {
    NETFILTER_IPTABLES,
    NETFILTER_NFTABLES
};
/* Return linuxfw's runner enum, including its iptables fallback on probe failures. */
int netfilter_detect(const char *hint, int ipv6);
/* Singleton: init borrows no storage; all calls return 0 or positive errno.
 * The selected native nftables or iptables runner owns kernel reconciliation. */
int netfilter_init(const char *tun, int ipv6);
enum {
    NETFILTER_ERROR_TEXT_MAX = 64
};
/* The text linuxfw logs for an error netfilter_init returned, built in out when it must be. */
const char *netfilter_error_text(int err, char out[NETFILTER_ERROR_TEXT_MAX]);
int netfilter_ipv6_available(void);
/* Apply prefs, with loopback-accept rules for the TUN's local addresses. */
int netfilter_set(const struct netfilter_prefs *prefs, const struct netprefix *local_addrs,
                  size_t count);
int netfilter_close(void);
#ifndef UTS_OMIT_OSROUTER
/* Remove chains left by an earlier daemon, as tailscaled's startup cleanup. */
void netfilter_cleanup(void);
/* Bound magicsock ports, including ephemeral ports, before enabling the firewall. */
void netfilter_ports(uint16_t ipv4, uint16_t ipv6);
#else
/* Without the OS router (ts_omit_osrouter) there is no firewall to open. */
static inline void netfilter_ports(uint16_t ipv4, uint16_t ipv6)
{
    (void)ipv4;
    (void)ipv6;
}
#endif
#endif

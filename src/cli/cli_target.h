/* Commands' targets: whether the backend can reach peers, which peer an argument names,
 * and the name a peer goes by. */
#ifndef SUBSCALE_CLI_TARGET_H
#define SUBSCALE_CLI_TARGET_H
#include "base/netaddr.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
struct cli_status;
struct cli_peer;

/* The first resolved address, with IPv4 preferred. Returns an errno value, or zero. */
int cli_resolve_host(const char *host, struct netaddr *address);
/* As cli_resolve_host, with an absolute loop_now deadline (0 means no limit). */
int cli_resolve_host_until(const char *host, struct netaddr *address, uint64_t deadline);

/* Whether st's backend can reach peers. When it cannot, prints the reference's description of
 * its state first, so a false answer needs no message of its own. */
bool cli_running(const struct cli_status *st);
/* Address order for CLI peers and relay endpoints, then port. */
int cli_netaddr_compare(const struct netaddr *a, const struct netaddr *b);
/* The IP a peer argument names: an address, a peer's name, or a DNS lookup. self says
 * whether it is this node's own. */
int cli_target_ip(const struct cli_status *st, const char *target, char ip[NETADDR_TEXT_MAX],
                  int *self);
/* dnsOrQuoteHostname: the DNS name without the tailnet suffix, else ("host"). */
void cli_display_name(char *out, size_t cap, const struct cli_status *st, const struct cli_peer *p);
/* The leading bytes remaining after dnsname.TrimSuffix. */
size_t cli_dns_base_len(const char *name, const char *suffix);
#endif

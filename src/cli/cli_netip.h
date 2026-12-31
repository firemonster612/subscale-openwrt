/* Address parsing and error wording shared by CLI commands. */
#ifndef SUBSCALE_CLI_NETIP_H
#define SUBSCALE_CLI_NETIP_H

#define CLI_NETIP_HOST_MAX 1024
#define CLI_NETIP_ERROR_MAX (8 * CLI_NETIP_HOST_MAX + 128)

/* Parses host as netip.ParseAddr does: 4 or 6 for the family of the address it holds, or 0
 * after writing Go's error, ParseAddr("host"): reason, to why. host is at most
 * CLI_NETIP_HOST_MAX bytes. */
int cli_netip_parse_addr(const char *host, char why[CLI_NETIP_ERROR_MAX]);
/* Split in place like net.SplitHostPort. On failure return Go's reason and leave text intact. */
const char *cli_netip_split_host_port(char *text, char **host, char **port);
/* strconv.ParseUint with base 10 and bitSize 16. Returns the reason, or NULL. */
const char *cli_netip_parse_port(const char *text, unsigned *port);
#endif

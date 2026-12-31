/* The local address netcheck binds its UDP sockets to, from --bind-address, --bind-port
 * or TS_DEBUG_NETCHECK_UDP_BIND. */
#ifndef SUBSCALE_CLI_NETCHECK_BIND_H
#define SUBSCALE_CLI_NETCHECK_BIND_H

/* Reads the address, starts the event loop and binds the checks' sockets on it, logging
 * each family's failure (every one when verbose). 0, or cli_fail's 1 for a bad flag or a
 * loop that cannot start. */
int cli_netcheck_bind(int verbose);
#endif

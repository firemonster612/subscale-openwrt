/* TCP streams for nc and the debug probes: through the daemon's dial upgrade, or direct. */
#ifndef SUBSCALE_CLI_DIAL_H
#define SUBSCALE_CLI_DIAL_H

/* Returns an owned TCP fd, using Dial-Self when the daemon requests it. */
int cli_dial_tcp(const char *host, unsigned port, int *fd);
#endif

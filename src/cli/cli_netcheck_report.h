/* netcheck's report as cmd/tailscale/cli/netcheck.go prints it: text, or netcheck.Report's
 * JSON indented or on one line. */
#ifndef SUBSCALE_CLI_NETCHECK_REPORT_H
#define SUBSCALE_CLI_NETCHECK_REPORT_H
#include "magic/netcheck.h"
#include <stddef.h>
struct netmap;

enum cli_netcheck_format {
    CLI_NETCHECK_TEXT,
    CLI_NETCHECK_JSON_INDENTED,
    CLI_NETCHECK_JSON_LINE
};
struct cli_netcheck_report {
    const struct netmap *map; /* the DERP map the checks ran against */
    enum cli_netcheck_format format;
    int verbose;     /* --verbose: each latency line names its region's ID */
    int os_has_ipv6; /* binding UDP to ::1 works independently of the probe sockets */
    /* Caller storage for the JSON report and its indented copy. */
    char *json, *pretty;
    size_t json_cap, pretty_cap;
};
/* Prints the report of r, completed at now (RFC 3339, as fmt_time writes it); 0, or
 * cli_fail's 1 when the JSON does not fit the caller's storage. */
int cli_netcheck_print(const struct cli_netcheck_report *rep, const struct netcheck_result *r,
                       const char *now);
void cli_netcheck_log_report(const struct cli_netcheck_report *rep,
                             const struct netcheck_result *r);
#endif

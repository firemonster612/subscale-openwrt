/* Pieces of a ServeConfig that serve status and the confirmation after an edit both print. */
#ifndef SUBSCALE_CLI_SERVE_PRINT_H
#define SUBSCALE_CLI_SERVE_PRINT_H
#include "serveconfig/serve_config.h"
#include <stddef.h>

/* A Web entry's handlers, mount points sorted by length as the reference prints them, and the
 * text of the row being printed. */
struct cli_serve_mounts {
    struct serve_view handlers;
    char keys[SERVE_HANDLERS_MAX][SERVE_KEY_MAX];
    unsigned count;
    char label[sizeof "|-- " + SERVE_KEY_MAX], desc[SERVE_STRING_MAX + 1];
};
void cli_serve_sort_mounts(struct cli_serve_mounts *m, struct serve_view handlers);
/* A handler's kind, "path", "proxy", "text" or "", and what it serves into desc. */
const char *cli_serve_describe(struct serve_view handler, char desc[SERVE_STRING_MAX + 1]);
/* host, then ":port" unless port is the scheme's default. */
enum {
    CLI_SERVE_ORIGIN_MAX = SERVE_KEY_MAX + sizeof ":65535"
};
void cli_serve_origin(char out[CLI_SERVE_ORIGIN_MAX], const char *host, size_t len,
                      const char *port, int standard);
/* Whether port serves plain HTTP. */
int cli_serve_is_http(struct serve_view v, const char *port);
struct cli_status;
/* A "|-- tcp://ip:port" line for each of this node's addresses. */
void cli_serve_ip_lines(const struct cli_status *st, const char *port);
/* The "|--> " line of a TCP handler's forward target. */
void cli_serve_forward_line(struct serve_view tcp);
#endif

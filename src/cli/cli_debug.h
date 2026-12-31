/* Helpers shared by the debug subcommands. */
#ifndef SUBSCALE_CLI_DEBUG_H
#define SUBSCALE_CLI_DEBUG_H
#include "cli/cli_http.h"
#include <stddef.h>

int cli_debug_pretty_prefs(void);
int cli_debug_file(const char *name);
int cli_debug_proxy(const char *method, const char *path, const char *body, size_t len);
/* A JSON response indented, then a newline. */
int cli_debug_print_json(const struct lc_response *r, const char *indent);

/* Rendering for responses of the daemon's debug routes (cli_debug_sorted.c). Without the
 * debug feature those routes are absent, so the request fails before anything is printed. */
#ifndef UTS_OMIT_DEBUG
/* control-knobs and current-netmap: keys sorted, as Go encodes a map, then indented. */
int cli_debug_print_sorted(struct lc_response *r, const char *indent);
/* statedir: the response's JSON string on its own line. */
int cli_debug_print_statedir(const struct lc_response *r);
#else
static inline int cli_debug_print_sorted(struct lc_response *r, const char *indent)
{
    (void)r;
    (void)indent;
    return 1;
}
static inline int cli_debug_print_statedir(const struct lc_response *r)
{
    (void)r;
    return 1;
}
#endif
#endif

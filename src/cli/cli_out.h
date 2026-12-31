/* The CLI's standard output and terminal prompts. */
#ifndef SUBSCALE_CLI_OUT_H
#define SUBSCALE_CLI_OUT_H
#include "proto/json_write.h"
#include <stddef.h>

void cli_out(const char *s, size_t n);
/* Stream JSON to stdout with two-space indentation and a trailing newline. */
struct cli_json_output {
    struct json_w w;
    struct json_window window;
    char *buf;
    size_t cap, used;
};
void cli_json_output_open(struct cli_json_output *out, char *buf, size_t cap);
void cli_json_output_start(struct cli_json_output *out, char *buf, size_t cap, const char *indent);
void cli_json_output_close(struct cli_json_output *out);
/* The log package's "2006/01/02 15:04:05 " prefix, on stderr. */
void cli_log_time(void);
/* prompt.YesNo: asks msg with [Y/n] or [y/N] when stdin and stdout are terminals and
 * returns the answer, or dflt without asking. */
int cli_yes_no(const char *msg, int dflt);
/* Go-compatible JSON indentation with line_prefix after each newline, built in the
 * scratch buffer (cli_scratch.h), so json must lie elsewhere; -1 when it is too large to
 * print. */
int cli_out_json(const char *json, size_t n, const char *indent, const char *line_prefix);
#define cli_out_indented(json, n, prefix) cli_out_json(json, n, "  ", prefix)
/* cli_out_json in the caller's cap bytes at pretty, for a caller holding the scratch. */
int cli_out_json_in(char *pretty, size_t cap, const char *json, size_t n, const char *indent,
                    const char *line_prefix);
#endif

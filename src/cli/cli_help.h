/* Reference-compatible renderers over the shared CLI catalogue. */
#ifndef SUBSCALE_CLI_HELP_H
#define SUBSCALE_CLI_HELP_H
/* The command's ffcli usage text, on stderr. */
void cli_help(unsigned index);
/* --json-docs: the visible command tree as one JSON line, on stdout. */
void cli_json_docs(void);
#endif

/* Streaming access to the pinned ffcli catalogue; strings are shared offsets. */
#ifndef SUBSCALE_CLI_CATALOG_H
#define SUBSCALE_CLI_CATALOG_H
#include <stddef.h>
#include <stdint.h>

struct cli_command {
    uint16_t name, short_help, long_help, usage, first_flag, parent;
    uint8_t nflags; /* how many flags, from first_flag */
    uint8_t attrs;  /* CLI_EXEC, CLI_HIDDEN and the other bits below */
};
enum {
    CLI_EXEC = 1,         /* has an Exec */
    CLI_DEFAULTS = 2,     /* help shows flag defaults */
    CLI_HIDDEN = 4,       /* left out of help and JSON docs */
    CLI_FFCOMPLETE = 8,   /* an ffcomplete shell command, with its own parse errors */
    CLI_LONG_NEWLINE = 16 /* LongHelp already ends in a newline. */
};
/* Flags are sorted by name. A hidden flag has only its name and type, a
 * base/flag.h enum flag_type. Help prints usage without its first back quotes. */
struct cli_catalog_flag {
    uint16_t name, usage, def, placeholder;
    uint8_t type, hidden;
};
/* The frame's flag storage. Generated rows check their tag against the member it uses. */
union cli_flag_value {
    int b;
    const char *s;
    int64_t i;
    uint64_t u;
};
enum cli_text_style {
    CLI_TEXT,
    CLI_JSON,
    CLI_FLAG_HELP,
    CLI_USAGE,
    CLI_TEMPLATE,
    CLI_FIRST_LINE,
    CLI_FLAG_DESCRIPTION
};
enum {
    CLI_PATH_MAX = 96 /* a command path or name, or a flag name, with its NUL */
};
void cli_catalog_command(unsigned index, struct cli_command *out);
void cli_catalog_flag(unsigned index, struct cli_catalog_flag *out);
/* The direct subcommand of parent called name, matched as Go's
 * strings.EqualFold does, or 0 when there is none. */
unsigned cli_catalog_child(unsigned parent, const char *name);
/* The next direct subcommand of parent after index after (0 for the first),
 * hidden ones included, or 0 after the last. */
unsigned cli_catalog_next_child(unsigned parent, unsigned after);
/* The command's path from the root, as "tailscale exit-node list". */
void cli_catalog_path(unsigned index, char out[CLI_PATH_MAX]);
/* The position of the command's flag called name[0..len) among its flags,
 * filling *out when out is not NULL, or -1 when it has no such flag. */
int cli_catalog_find_flag(unsigned command, const char *name, size_t len,
                          struct cli_catalog_flag *out);
/* Copies one string, NUL-terminated, returning its full length. */
size_t cli_catalog_text(uint16_t offset, char *out, size_t cap);
/* Emits a string without retaining its decoded bytes. FLAG_HELP indents
 * newlines as flag help does and drops the first two back quotes. */
void cli_catalog_write(uint16_t offset, int fd, enum cli_text_style style);
/* Templates use the catalogue callback command; options alter its boolean values. */
int cli_catalog_script(const char *shell, int descriptions, int flags);
void cli_catalog_licenses(void);
/* The reference's plain `tailscale version` text. */
void cli_catalog_version(void);
#endif

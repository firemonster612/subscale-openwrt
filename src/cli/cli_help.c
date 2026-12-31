/* Render ffcli help and JSON docs without retaining the decoded catalogue. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_help.h"
#include "base/feature.h"
#include "base/flag.h"
#include "base/fmt.h"
#include "cli/cli_catalog.h"
#include <stdint.h>
#include <string.h>

/* The next visible subcommand of parent after index after, or 0. */
static unsigned next_shown(unsigned parent, unsigned after)
{
    struct cli_command c;
    do {
        after = cli_catalog_next_child(parent, after);
        if (after)
            cli_catalog_command(after, &c);
    } while (after && (c.attrs & CLI_HIDDEN));
    return after;
}
static void subcommands(unsigned parent)
{
    size_t width = 0;
    char name[CLI_PATH_MAX];
    for (unsigned i = next_shown(parent, 0); i; i = next_shown(parent, i)) {
        struct cli_command c;
        cli_catalog_command(i, &c);
        size_t n = cli_catalog_text(c.name, name, sizeof name);
        if (n > width)
            width = n;
    }
    fd_printf(2, "SUBCOMMANDS\n");
    for (unsigned i = next_shown(parent, 0); i; i = next_shown(parent, i)) {
        struct cli_command c;
        cli_catalog_command(i, &c);
        cli_catalog_text(c.name, name, sizeof name);
        fd_printf(2, "  %-*s  ", (int)width, name);
        cli_catalog_write(c.short_help, 2, CLI_TEXT);
        fd_printf(2, "\n");
    }
}
static void flag_help(const struct cli_command *c)
{
    fd_printf(2, "FLAGS\n");
    for (unsigned i = 0; i < c->nflags; i++) {
        struct cli_catalog_flag f;
        cli_catalog_flag(c->first_flag + i, &f);
        if (f.hidden)
            continue;
        char name[CLI_PATH_MAX];
        cli_catalog_text(f.name, name, sizeof name);
        fd_printf(2, "  --%s", name);
        if (flag_is_bool(f.type))
            fd_printf(2, ", --%s=false", name);
        else if (f.placeholder) {
            fd_printf(2, " ");
            cli_catalog_write(f.placeholder, 2, CLI_TEXT);
        }
        fd_printf(2, "\n    \t");
        cli_catalog_write(f.usage, 2, CLI_FLAG_HELP);
        if ((c->attrs & CLI_DEFAULTS) && f.def) {
            fd_printf(2, " (default ");
            cli_catalog_write(f.def, 2, CLI_TEXT);
            fd_printf(2, ")");
        }
        fd_printf(2, "\n");
    }
}
void cli_help(unsigned index)
{
    struct cli_command c;
    cli_catalog_command(index, &c);
    if (c.short_help) {
        cli_catalog_write(c.short_help, 2, CLI_TEXT);
        fd_printf(2, "\n\n");
    }
    unsigned first_child = cli_catalog_next_child(index, 0);
    if (UTS_HAS_COMPLETION && !UTS_HAS_COMPLETION_SCRIPTS && first_child) {
        struct cli_command child;
        cli_catalog_command(first_child, &child);
        /* ffcomplete removes __complete from the list before rendering usage. */
        if (child.attrs & CLI_FFCOMPLETE)
            first_child = next_shown(index, 0);
    }
    fd_printf(2, "USAGE\n  ");
    cli_catalog_write(c.usage ? c.usage : c.name, 2, CLI_USAGE);
    fd_printf(2, "\n");
    if (c.long_help) {
        fd_printf(2, "\n");
        cli_catalog_write(c.long_help, 2, CLI_TEXT);
        if (!(c.attrs & CLI_LONG_NEWLINE) || c.nflags || first_child)
            fd_printf(2, "\n");
    }
    if (first_child) {
        fd_printf(2, "\n");
        subcommands(index);
    }
    if (c.nflags) {
        fd_printf(2, "\n");
        flag_help(&c);
    }
}
static void quoted(uint16_t offset)
{
    fd_printf_stdout("\"");
    cli_catalog_write(offset, 1, CLI_JSON);
    fd_printf_stdout("\"");
}
static uint16_t description_offset(const struct cli_command *c)
{
    if (c->long_help)
        return c->long_help;
    if (c->short_help)
        return c->short_help;
    return c->usage;
}

static void json_command(unsigned index)
{
    struct cli_command c;
    cli_catalog_command(index, &c);
    char name[CLI_PATH_MAX];
    cli_catalog_text(c.name, name, sizeof name);
    fd_printf_stdout("{\"Name\":\"%s\",\"Desc\":", name);
    quoted(description_offset(&c));
    unsigned first = next_shown(index, 0);
    for (unsigned i = first; i; i = next_shown(index, i)) {
        fd_printf_stdout(i == first ? ",\"Subcommands\":[" : ",");
        json_command(i);
    }
    if (first)
        fd_printf_stdout("]");
    unsigned n = 0;
    for (unsigned i = 0; i < c.nflags; i++) {
        struct cli_catalog_flag f;
        cli_catalog_flag(c.first_flag + i, &f);
        if (f.hidden)
            continue;
        fd_printf_stdout(n++ ? "," : ",\"Flags\":[");
        fd_printf_stdout("{\"Name\":");
        quoted(f.name);
        fd_printf_stdout(",\"Desc\":");
        quoted(f.usage);
        fd_printf_stdout("}");
    }
    if (n)
        fd_printf_stdout("]");
    fd_printf_stdout("}");
}
void cli_json_docs(void)
{
    json_command(0);
    fd_printf_stdout("\n");
}

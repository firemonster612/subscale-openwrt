/* Catalogue tree navigation, and the frame's failure for commands not ported yet.
 * The cli-docs scenario diffs help, parse errors and docs against the reference. */
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli_child.h"
#include <stdio.h>
#include <string.h>

/* Every cli_commands.h row names a catalogue command of this build, word by word: a typo
 * would otherwise run as "not implemented". */
static void command_rows_resolve(void)
{
#define ROW(path, handler) path,
    static const char *const rows[] = {CLI_COMMANDS(ROW)};
#undef ROW
    for (size_t r = 0; r < sizeof rows / sizeof rows[0]; r++) {
        unsigned at = 0;
        char words[CLI_PATH_MAX];
        CHECK(strlen(rows[r]) < sizeof words);
        strcpy(words, rows[r]);
        for (char *word = strtok(words, " "); word; word = strtok(NULL, " ")) {
            at = cli_catalog_child(at, word);
            if (!at)
                fd_printf(2, "cli_commands.h row \"%s\": no command \"%s\"\n", rows[r], word);
            CHECK(at);
        }
    }
}

static void error_prefix(int argc, char **argv, int code, const char *prefix)
{
    char output[16384];
    CHECK(cli_run(argc, argv, CLI_STDERR, output, sizeof output) == code);
    CHECK(!strncmp(output, prefix, strlen(prefix)));
}
int main(void)
{
    command_rows_resolve();
    unsigned debug = cli_catalog_child(0, "debug");
    CHECK(debug && cli_catalog_child(debug, "watch-ipn") > debug);
    CHECK(!cli_catalog_child(0, "watch-ipn"));
    unsigned exit_node = cli_catalog_child(0, "exit-node"), children = 0;
    for (unsigned i = cli_catalog_next_child(exit_node, 0); i;
         i = cli_catalog_next_child(exit_node, i)) {
        struct cli_command c;
        cli_catalog_command(i, &c);
        CHECK(c.parent == exit_node && i > exit_node);
        children++;
    }
    CHECK(children == 2);
    char path[CLI_PATH_MAX];
    cli_catalog_path(cli_catalog_child(exit_node, "LIST"), path);
    CHECK_STR(path, "tailscale exit-node list");
    if (cli_catalog_child(0, "drive")) {
        char *extra[] = {"tailscale", "drive", "list", "extra"};
        error_prefix(4, extra, 1, "usage: tailscale drive list\n");
    }
    return 0;
}

/* Generate shell callback candidates from the pinned ffcli command and flag catalogue. */
/* After cmd/tailscale/cli/ffcomplete/internal/complete.go. Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "cli/cli_completion.h"
#include "base/flag.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_help.h"
#include "cli/cli_profiles.h"
#include "cli/cli_status.h"
#include "cli_dispatch.inc"
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct completion {
    unsigned command;
    uint64_t given;
    const char *word;
    const char *pending_flag; /* a final non-bool flag in the preceding words */
    int argc;                 /* positional arguments before word */
    bool flags, descs;
};

static struct cli_completion_flags root_flags;

void cli_completion_root_flags(uint64_t given, const char **socket_path)
{
    root_flags = (struct cli_completion_flags){.given = given, .socket_path = socket_path};
}

static const char *cut_dash(const char *arg)
{
    return arg[0] == '-' ? arg + 1 + (arg[1] == '-') : arg;
}

static bool starts_with(const char *word, const char *prefix)
{
    return !strncmp(word, prefix, strlen(prefix));
}

/* ffcomplete stops splitting at the first unrecognized flag without an equals sign.
 * A flag awaiting its value is held back for value completion. */
static int split_flags(struct completion *c, int argc, char **argv)
{
    int i = 0;
    while (i < argc) {
        const char *arg = argv[i], *name = cut_dash(arg);
        if (arg == name || !strcmp(arg, "--"))
            break;
        struct cli_catalog_flag f;
        if (strchr(name, '=')) {
            i++;
            continue;
        }
        if (cli_catalog_find_flag(c->command, name, strlen(name), &f) < 0)
            break;
        if (!flag_is_bool(f.type) && i + 1 == argc) {
            c->pending_flag = name;
            c->flags = true;
            break;
        }
        i += flag_is_bool(f.type) ? 1 : 2;
    }
    return i;
}

static void print_flagset(const struct cli_command *command, const char *name)
{
    fd_printf(2, "Usage of %s:\n", name);
    for (unsigned i = 0; i < command->nflags; i++) {
        struct cli_catalog_flag f;
        cli_catalog_flag(command->first_flag + i, &f);
        char flag[CLI_PATH_MAX];
        size_t len = cli_catalog_text(f.name, flag, sizeof flag);
        fd_printf(2, "  -%s", flag);
        if (f.placeholder) {
            fd_printf(2, " ");
            cli_catalog_write(f.placeholder, 2, CLI_TEXT);
        }
        fd_printf(2, "%s%s", len == 1 && !f.placeholder ? "\t" : "\n    \t",
                  f.hidden ? "HIDDEN: " : "");
        cli_catalog_write(f.usage, 2, CLI_FLAG_HELP);
        fd_printf(2, "\n");
    }
    /* Go flag.PrintDefaults probes each onceFlagValue's zero value. Its String
     * call panics because the wrapped flag.Value is nil. */
    if (command->nflags)
        fd_printf(2, "\n");
    for (unsigned i = 0; i < command->nflags; i++) {
        struct cli_catalog_flag f;
        cli_catalog_flag(command->first_flag + i, &f);
        fd_printf(2, "panic calling String method on zero cli.onceFlagValue for flag ");
        cli_catalog_write(f.name, 2, CLI_TEXT);
        fd_printf(2, ": runtime error: invalid memory address or nil pointer dereference\n");
    }
}

static int flag_failure(unsigned index, int parsed, const char *error)
{
    struct cli_command command;
    cli_catalog_command(index, &command);
    char name[CLI_PATH_MAX];
    cli_catalog_text(command.name, name, sizeof name);
    if (!index || index == CLI_COMMAND_INDEX("completion") ||
        index == CLI_COMMAND_INDEX("completion __complete")) {
        cli_help(index);
    } else {
        char flagset[CLI_PATH_MAX];
        cli_catalog_flagset_name(index, flagset);
        print_flagset(&command, flagset);
    }
    if (parsed == FLAG_HELP)
        return CLI_COMPLETE_ERROR;
    cli_fail("%s flag parsing: error parsing commandline arguments: %s", name, error);
    return -CLI_COMPLETE_ERROR;
}

static int walk(struct completion *c, int argc, char **argv)
{
    struct cli_completion_flags flags = root_flags;
    for (;;) {
        int n = split_flags(c, argc, argv);
        int parsed = cli_completion_parse_flags(c->command, n, argv, &flags);
        if (parsed < 0)
            return flag_failure(c->command, parsed, flags.error);
        if (n < argc && (!strcmp(argv[n], "--") || c->pending_flag))
            n++;
        argc -= n;
        argv += n;
        unsigned child = argc ? cli_catalog_child(c->command, argv[0]) : 0;
        if (!child)
            break;
        c->command = child;
        flags.given = 0;
        argc--;
        argv++;
    }
    c->given = flags.given;
    c->argc = argc;
    if (argc)
        c->flags = false;
    return CLI_COMPLETE_DEFAULT;
}

static void candidate(const struct completion *c, const char *dash, const char *name, uint16_t desc,
                      enum cli_text_style style)
{
    fd_printf_stdout("%s%s", dash, name);
    if (c->descs && desc) {
        fd_printf_stdout("\t");
        cli_catalog_write(desc, 1, style);
    }
    fd_printf_stdout("\n");
}

static void flag_names(const struct completion *c)
{
    struct cli_command command;
    cli_catalog_command(c->command, &command);
    const char *prefix = cut_dash(c->word);
    int dashes = (int)(prefix - c->word);
    for (unsigned i = 0; i < command.nflags; i++) {
        if (c->given >> i & 1)
            continue;
        struct cli_catalog_flag f;
        cli_catalog_flag(command.first_flag + i, &f);
        char name[CLI_PATH_MAX];
        cli_catalog_text(f.name, name, sizeof name);
        if (!starts_with(name, prefix))
            continue;
        static const char *const dash[] = {"", "-", "--"};
        int n = !*prefix && name[1] ? 2 : dashes;
        candidate(c, dash[n], name, f.usage, CLI_FLAG_DESCRIPTION);
    }
}

static void subcommands(const struct completion *c)
{
    for (unsigned i = cli_catalog_next_child(c->command, 0); i;
         i = cli_catalog_next_child(c->command, i)) {
        struct cli_command sub;
        cli_catalog_command(i, &sub);
        char name[CLI_PATH_MAX];
        cli_catalog_text(sub.name, name, sizeof name);
        if (starts_with(name, c->word))
            candidate(c, "", name, sub.short_help, CLI_FIRST_LINE);
    }
}

static void bool_values(const char *prefix)
{
    static const char *const values[][4] = {{"true", "TRUE", "True", "1"},
                                            {"false", "FALSE", "False", "0"}};
    for (unsigned i = 0; i < 2; i++)
        for (unsigned j = 0; j < 4; j++)
            if (starts_with(values[i][j], prefix)) {
                fd_printf_stdout("%s\n", values[i][j]);
                break;
            }
}

static int localapi_failure(const struct completion *c, const char *what)
{
    struct cli_command command;
    cli_catalog_command(c->command, &command);
    char name[CLI_PATH_MAX];
    cli_catalog_text(command.name, name, sizeof name);
    cli_fail("completing %s %s: %s", name, what, cli_error_text());
    return -CLI_COMPLETE_ERROR;
}

static int flag_values(const struct completion *c, const char *name, size_t len, const char *value)
{
    struct cli_catalog_flag f;
    if (cli_catalog_find_flag(c->command, name, len, &f) < 0)
        return CLI_COMPLETE_DEFAULT;
    if (c->command == CLI_COMMAND_INDEX("set") && len == sizeof "exit-node" - 1 &&
        !memcmp(name, LIT("exit-node"))) {
        const struct cli_status *status = cli_get_status(CLI_STATUS_WITH_PEERS);
        if (!status)
            return localapi_failure(c, "flag exit-node");
        cli_completion_peers(status, true, c->descs);
        return CLI_COMPLETE_NO_FILES;
    }
    if (f.type == FLAG_CONFLICT) {
        cli_completion_conflicts(value);
        return CLI_COMPLETE_NO_FILES;
    }
    if (flag_is_bool(f.type))
        bool_values(value);
    return CLI_COMPLETE_DEFAULT;
}

static int complete_args(const struct completion *c)
{
    bool host = c->command == CLI_COMMAND_INDEX("ping") || c->command == CLI_COMMAND_INDEX("nc");
    bool profile = c->command == CLI_COMMAND_INDEX("switch");
    const struct cli_status *peers = NULL;
    struct cli_profiles profiles;
    /* ffcomplete discards ordinary candidates if a callback fails. Fetch first. */
    if (host && !c->argc) {
        peers = cli_get_status(CLI_STATUS_WITH_PEERS);
        if (!peers)
            return localapi_failure(c, "args");
    }
    if (profile && cli_profiles_fetch(&profiles))
        return localapi_failure(c, "args");
    if (c->flags)
        flag_names(c);
    subcommands(c);
    if (peers)
        cli_completion_peers(peers, false, c->descs);
    if (profile)
        cli_completion_profiles(&profiles, c->descs);
    return host || profile ? CLI_COMPLETE_NO_FILES : CLI_COMPLETE_DEFAULT;
}

static int complete(struct completion *c, int argc, char **argv)
{
    int status = walk(c, argc, argv);
    if (status)
        return status;
    if (c->flags && c->pending_flag)
        return flag_values(c, c->pending_flag, strlen(c->pending_flag), c->word);
    const char *name = cut_dash(c->word);
    const char *eq = strchr(name, '=');
    if (c->flags && name != c->word && eq)
        return flag_values(c, name, (size_t)(eq - name), eq + 1);
    return complete_args(c);
}

int cli_completion(int argc, char **argv)
{
    const char *debug = getenv("BASH_COMP_DEBUG_FILE");
    if (debug && *debug) {
        int fd = open(debug, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0)
            return cli_fail("opening debug file: open %s: %s", debug, go_errno_text(errno));
        close(fd);
    }
    struct completion c = {
        .word = argc ? argv[argc - 1] : "",
        .descs = cli_flag_bool("descs", 1),
    };
    c.flags = cli_flag_bool("flags", 1) || *c.word == '-';
    int status = complete(&c, argc ? argc - 1 : 0, argv);
    fd_printf_stdout(":%d\n", status < 0 ? -status : status);
    if (status == CLI_COMPLETE_ERROR)
        cli_help(CLI_COMMAND_INDEX("completion __complete"));
    return status < 0;
}

/* Parse every reference command before invoking its implementation or the explicit stub. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_frame.h"
#include "base/ascii.h"
#include "base/flag.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli/cli_completion.h"
#include "cli/cli_help.h"
#include "cli_dispatch.inc" /* generated in build/generated*, on the include path */
#include "crypto/crypto.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The command being parsed or run, and its flags' values. */
static struct {
    unsigned command;
    struct flag_set set;
    union cli_flag_value values[FLAG_MAX];
    const char *format;
    char cleaned_args[1024]; /* argv borrows this through the sudo hint */
} frame;

void cli_frame_clear(void)
{
    crypto_wipe(&frame, sizeof frame);
}

static int find(void *ctx, const char *name, size_t len, struct flag *out)
{
    (void)ctx;
    struct cli_catalog_flag f;
    int k = cli_catalog_find_flag(frame.command, name, len, &f);
    if (k >= 0) {
        void *v = f.type == FLAG_FORMAT || f.type == FLAG_FORMAT_BOOL ? (void *)&frame.format
                                                                      : &frame.values[k];
        *out = (struct flag){NULL, f.type, v};
    }
    return k;
}
/* The value of the running command's flag name, or NULL when it was not
 * given. A name that is not one of its flags of types is a handler bug. */
static const union cli_flag_value *value(const char *name, unsigned types)
{
    struct cli_catalog_flag f;
    int k = cli_catalog_find_flag(frame.command, name, strlen(name), &f);
    if (k < 0 || !(types >> f.type & 1)) {
        char what[96];
        fmt(what, sizeof what, "the command has no such flag -%s", name);
        cli_internal_error(what);
    }
    return frame.set.given >> k & 1 ? &frame.values[k] : NULL;
}
int cli_flag_given(const char *name)
{
    return value(name, ~0u) != NULL;
}
int cli_flag_count(void)
{
    int n = 0;
    for (uint64_t given = frame.set.given; given; given &= given - 1)
        n++;
    return n;
}
int cli_flag_bool(const char *name, int fallback)
{
    const union cli_flag_value *v = value(name, 1u << FLAG_BOOL | 1u << FLAG_TRUE | 1u << FLAG_BG);
    return v ? v->b : fallback;
}
const char *cli_flag_str(const char *name, const char *fallback)
{
    const union cli_flag_value *v =
        value(name, 1u << FLAG_STRING | 1u << FLAG_CONFLICT | 1u << FLAG_SCHEMA);
    return v ? v->s : fallback;
}
const char *cli_flag_format(void)
{
    return frame.format ? frame.format : "";
}
int64_t cli_flag_int(const char *name, int64_t fallback)
{
    const union cli_flag_value *v = value(name, 1u << FLAG_INT | 1u << FLAG_DURATION);
    return v ? v->i : fallback;
}
uint64_t cli_flag_uint(const char *name, uint64_t fallback)
{
    const union cli_flag_value *v = value(name, 1u << FLAG_UINT);
    return v ? v->u : fallback;
}
int cli_usage(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    cli_help(frame.command);
    return 0;
}

/* CleanUpArgs: --authkey and --posture-checking, alone or with =value, become
 * --auth-key and --report-posture. Rewrites with a value are stored in buf;
 * one that does not fit is left as it was. */
static void clean_up_args(int argc, char **argv, char *buf, size_t cap)
{
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (*arg++ != '-')
            continue;
        arg += *arg == '-';
        char *name;
        if (!strncmp(arg, LIT("authkey"))) {
            arg += sizeof "authkey" - 1;
            name = "--auth-key";
        } else if (!strncmp(arg, LIT("posture-checking"))) {
            arg += sizeof "posture-checking" - 1;
            name = "--report-posture";
        } else
            continue;
        if (!*arg)
            argv[i] = name;
        else if (*arg == '=') {
            size_t n = fmt(buf, cap, "%s%s", name, arg);
            if (n < cap) {
                argv[i] = buf;
                buf += n + 1;
                cap -= n + 1;
            }
        }
    }
}
/* sanitizeOutput: auth keys in text become tskey-XXXX. */
static void sanitize(char *text)
{
    for (char *key = text; (key = strstr(key, "tskey-"));) {
        key += 6;
        while (ascii_is_alnum(*key) || *key == '-')
            *key++ = 'X';
    }
}
/* The root sanitizes parse errors. ffcomplete's own commands print theirs as
 * is, then once more, and exit 1. */
static int parse_error(char *error)
{
    struct cli_command c;
    cli_catalog_command(frame.command, &c);
    if (!(c.attrs & CLI_FFCOMPLETE))
        sanitize(error);
    fd_printf(2, "%s\n", error);
    cli_help(frame.command);
    if (!(c.attrs & CLI_FFCOMPLETE))
        return CLI_EXIT_USAGE;
    fd_printf(2, "error parsing commandline arguments: %s\n", error);
    return 1;
}
/* ffcli's NoExecError for a command group run without a known subcommand. */
static int no_exec(const char *path, int argc, char **argv)
{
    unsigned child = cli_catalog_next_child(frame.command, 0);
    if (!child)
        return cli_fail("terminal command (%s) doesn't define an Exec function",
                        strrchr(path, ' ') + 1);
    if (argc)
        return cli_fail("%s: unknown subcommand: %s", path, argv[0]);
    char names[1024] = "";
    size_t n = 0;
    for (unsigned i = child; i && n < sizeof names; i = cli_catalog_next_child(frame.command, i)) {
        struct cli_command entry;
        char name[CLI_PATH_MAX];
        cli_catalog_command(i, &entry);
        cli_catalog_text(entry.name, name, sizeof name);
        n += fmt(names + n, sizeof names - n, "%s%s", n ? ", " : "", name);
    }
    return cli_fail("%s: missing subcommand: %s", path, names);
}
static int run(int argc, char **argv)
{
    /* tools/cli-docs.py generates CLI_COMMAND_INDEX. GCC and clang fold it to the row's catalogue
     * index at compile time; a path missing from the catalogue fails to compile as a negative
     * array designator. */
    static cli_handler *const handlers[CLI_DISPATCH_COUNT] = {
#define CLI_ROW(path, handler) [CLI_COMMAND_INDEX(path)] = (handler),
        CLI_COMMANDS(CLI_ROW)
#undef CLI_ROW
    };
    if (handlers[frame.command])
        return handlers[frame.command](argc, argv);
    char path[CLI_PATH_MAX];
    cli_catalog_path(frame.command, path);
    struct cli_command c;
    cli_catalog_command(frame.command, &c);
    if (!(c.attrs & CLI_EXEC))
        return no_exec(path, argc, argv);
    return cli_fail("%s: not implemented in Subscale", path);
}
#ifndef UTS_OMIT_COMPLETION
int cli_completion_parse_flags(unsigned command, int argc, char **argv,
                               struct cli_completion_flags *flags)
{
    unsigned callback = frame.command;
    uint64_t callback_flags = frame.set.given;
    frame.command = command;
    uint64_t before = command == callback ? callback_flags : flags->given;
    frame.set.given = before;
    int n = flag_parse_more(&frame.set, argc, argv, cli_completion_validate_flag);
    flags->given = frame.set.given;
    flags->error = frame.set.error;
    if (!command && argc && n >= 0) {
        int socket = cli_catalog_find_flag(0, "socket", sizeof "socket" - 1, NULL);
        if ((flags->given & ~before) >> socket & 1)
            *flags->socket_path = frame.values[socket].s;
    }
    if (n == FLAG_ERROR) {
        struct cli_command c;
        cli_catalog_command(command, &c);
        char message[FLAG_ERROR_MAX];
        fmt_copy(message, sizeof message, flags->error);
        if (!(c.attrs & CLI_FFCOMPLETE))
            sanitize(message);
        fd_printf(2, "%s\n", message);
    }
    frame.command = callback;
    frame.set.given = callback_flags;
    return n;
}
#endif

int cli_frame(int argc, char **argv, const char **socket_path)
{
    clean_up_args(argc, argv, frame.cleaned_args, sizeof frame.cleaned_args);
    char *version[] = {"version"}, *help[] = {"--help"};
    if (argc == 1) {
        if (!strcmp(argv[0], "-V") || !strcmp(argv[0], "--version"))
            argv = version;
        else if (!strcmp(argv[0], "help"))
            argv = help;
    }
    frame.command = 0;
    frame.format = NULL;
    frame.set.find = find;
    frame.set.once = 1;
    for (;;) {
        int n = flag_parse(&frame.set, argc, argv);
        if (n == FLAG_HELP) {
            cli_help(frame.command);
            return 0;
        }
        if (n == FLAG_ERROR)
            return parse_error(frame.set.error);
        if (!frame.command) {
            *socket_path = cli_flag_str("socket", *socket_path);
            cli_completion_root_flags(frame.set.given, socket_path);
        }
        unsigned child = n < argc ? cli_catalog_child(frame.command, argv[n]) : 0;
        if (!child)
            return run(argc - n, argv + n);
        frame.command = child;
        argc -= n + 1;
        argv += n + 1;
    }
}

int cli_reject_args(int argc, char **argv)
{
    if (!argc)
        return 0;
    char q[512];
    flag_quote_args(q, sizeof q, argc, argv);
    return cli_fail("too many non-flag arguments: %s", q);
}

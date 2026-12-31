/* Every executable catalogue command has a handler or a named exception.
 * The handler and its helpers can read only flags in that command's frame, the preference
 * flags cli_pref_read takes from its table included. */
#include "base/feature.h"
#include "base/flag.h"
#include "base/fmt.h"
#include "cli/cli_catalog.h"
#include "cli/cli_commands.h"
#include "cli/cli_prefs.h"
#include "cli_flag_reads.inc"
#include "prefs/ipn_prefs.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

static const char *const handler_paths[] = {
#define HANDLER_PATH(path, handler) path,
    CLI_COMMANDS(HANDLER_PATH)
#undef HANDLER_PATH
};

enum access_type {
    ACCESS_GIVEN = (1u << (FLAG_FORMAT_BOOL + 1)) - 1,
    ACCESS_BOOL = 1u << FLAG_BOOL | 1u << FLAG_TRUE | 1u << FLAG_BG,
    ACCESS_STR = 1u << FLAG_STRING | 1u << FLAG_CONFLICT | 1u << FLAG_SCHEMA,
    ACCESS_INT = 1u << FLAG_INT | 1u << FLAG_DURATION,
    ACCESS_UINT = 1u << FLAG_UINT,
};

static const struct flag_read {
    const char *path, *function, *name;
    enum access_type types;
    bool computed;
} flag_reads[] = {
#define CLI_READ(path, function, types, name, computed) \
    {path, #function, name, ACCESS_##types, computed},
#define HANDLER_READS(path, handler) CLI_READS_##handler(path)
    CLI_COMMANDS(HANDLER_READS)
        CLI_READS_cli_frame("") /* The parser reads --socket on the root frame. */
#undef HANDLER_READS
#undef CLI_READ
};

static bool computed_name(const struct flag_read *read)
{
    /* record_given_flags iterates the current command's own catalogue. */
    if (!strcmp(read->function, "record_given_flags") && !strcmp(read->name, "name"))
        return true;
    /* cli_debug_watch iterates its list of watch option names. */
    if (!strcmp(read->function, "cli_debug_watch") && !strcmp(read->name, "flags[i].name"))
        return true;
    /* select_type derives the port flag from the serve type, skipping HTTP for funnel. */
    return !strcmp(read->function, "select_type") &&
        !strcmp(read->name, "cli_serve_type_name(type)");
}

static bool optional_flag(const struct flag_read *read)
{
    /* qr_format short-circuits before either read in a build with QR codes omitted. */
    if (!UTS_HAS_QRCODES && !strcmp(read->function, "qr_format"))
        return !strcmp(read->name, "qr") || !strcmp(read->name, "qr-format");
    if (!UTS_HAS_ROUTECHECK && !strcmp(read->path, "exit-node suggest"))
        return !strcmp(read->name, "force-probe");
    if (strcmp(read->path, "funnel"))
        return false;
    /* The shared setup reads these flags only in serve mode. */
    if (!strcmp(read->function, "cli_serve_flags"))
        return !strcmp(read->name, "accept-app-caps") || !strcmp(read->name, "service");
    if (!strcmp(read->function, "serve_run"))
        return !strcmp(read->name, "service") || !strcmp(read->name, "tun");
    return !strcmp(read->function, "select_type") && !strcmp(read->name, "tun");
}

/* cli_pref_read reads the preference table's rows for the command: set's settable rows,
 * up's and login's up rows, a bool flag with the bool accessor and the others as strings. */
static void check_pref_flags(unsigned command, const char *path, const char *below)
{
    enum cli_pref_mode mode = strcmp(below, "set") ? CLI_PREF_UP : CLI_PREF_SET;
    struct ipn_prefs defaults;
    ipn_prefs_default(&defaults, IPN_ROUTES_STAGED);
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++) {
        if (mode == CLI_PREF_UP ? !cli_pref_is_up(i) : !cli_pref_settable(i))
            continue;
        const char *name = cli_pref_name(i), *error = NULL;
        char value[256];
        enum access_type types =
            cli_pref_value(value, sizeof value, i, &defaults, NULL) == CLI_VALUE_BOOL ? ACCESS_BOOL
                                                                                      : ACCESS_STR;
        struct cli_catalog_flag flag;
        if (cli_catalog_find_flag(command, name, strlen(name), &flag) < 0)
            error = "is absent from the catalogue";
        else if (!(types & (1u << flag.type)))
            error = "is read with the wrong accessor";
        if (error) {
            fd_printf(2, "%s: preference flag %s %s (cli_pref_read)\n", path, name, error);
            exit(1);
        }
    }
}

static void check_flags(unsigned command, const char *path, const char *below)
{
    for (size_t i = 0; i < sizeof flag_reads / sizeof flag_reads[0]; i++) {
        const struct flag_read *read = &flag_reads[i];
        if (strcmp(read->path, below))
            continue;
        struct cli_catalog_flag flag;
        const char *error;
        if (read->computed && !strcmp(read->function, "cli_pref_read")) {
            check_pref_flags(command, path, below);
            continue;
        }
        if (read->computed) {
            if (computed_name(read))
                continue;
            error = "has an unlisted computed name";
        } else if (cli_catalog_find_flag(command, read->name, strlen(read->name), &flag) < 0) {
            if (optional_flag(read))
                continue;
            error = "is absent from the catalogue";
        } else if (!(read->types & (1u << flag.type)))
            error = "is read with the wrong accessor";
        else
            continue;
        fd_printf(2, "%s: flag %s %s (%s)\n", path, read->name, error, read->function);
        exit(1);
    }
}

static bool is_unimplemented(const char *path)
{
    /* The catalogue still lists bugreport when debug is omitted and dispatch drops its row. */
    return !UTS_HAS_DEBUG && !strcmp(path, "bugreport");
}

/* These groups use the frame's default missing/unknown-subcommand handler. */
static bool uses_default_group_handler(const char *path)
{
    return !strcmp(path, "configure") || !strcmp(path, "dns") || !strcmp(path, "drive") ||
        !strcmp(path, "exit-node");
}

/* Each command has its own frame. Ancestor flags are consumed before switching frames. */
static void check_commands(unsigned command, bool *seen)
{
    char path[CLI_PATH_MAX];
    cli_catalog_path(command, path);
    const char *below = path + strlen("tailscale") + (command != 0);
    unsigned count = 0;
    for (size_t i = 0; i < sizeof handler_paths / sizeof handler_paths[0]; i++)
        if (!strcmp(handler_paths[i], below)) {
            seen[i] = true;
            count++;
        }
    struct cli_command c;
    cli_catalog_command(command, &c);
    unsigned expected =
        (c.attrs & CLI_EXEC) ? !is_unimplemented(below) : !uses_default_group_handler(below);
    if (count != expected) {
        fd_printf(2, "%s: expected %u handler rows, found %u\n", path, expected, count);
        exit(1);
    }
    check_flags(command, path, below);
    for (unsigned i = cli_catalog_next_child(command, 0); i; i = cli_catalog_next_child(command, i))
        check_commands(i, seen);
}

int main(void)
{
    bool seen[sizeof handler_paths / sizeof handler_paths[0]] = {0};
    check_commands(0, seen);
    for (size_t i = 0; i < sizeof seen / sizeof seen[0]; i++)
        if (!seen[i]) {
            fd_printf(2, "tailscale %s: handler has no catalogue command\n", handler_paths[i]);
            return 1;
        }
    return 0;
}

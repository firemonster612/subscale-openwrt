/* Render current preferences using the reference's set flag names. */
/* After Tailscale cmd/tailscale/cli/get.go, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_out.h"
#include "cli/cli_prefs.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <string.h>

/* Whether get prints flag i: the one asked for, or every visible one (only < 0). */
static int selected(unsigned i, int only)
{
    return only >= 0 ? i == (unsigned)only : cli_pref_visible(i);
}

/* The settable flag named name, or -1. */
static int find(const char *name)
{
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++)
        if (cli_pref_settable(i) && !strcmp(cli_pref_name(i), name))
            return (int)i;
    return -1;
}

/* How get prints: a NAME/VALUE table (or the one value asked for), JSON, or set's flags.
 * --json wins over --set-flags. */
enum get_format {
    GET_TEXT,
    GET_JSON,
    GET_FLAGS
};

static void output(const struct ipn_prefs *p, const struct cli_status *st, int only,
                   enum get_format format)
{
    static char value[IPN_ROUTES_JSON], flag[IPN_ROUTES_JSON + 512];
    struct json_w w;
    cli_json_body_take(&w);
    size_t width = 4;
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++)
        if (selected(i, only) && strlen(cli_pref_name(i)) > width)
            width = strlen(cli_pref_name(i));
    if (format == GET_JSON)
        json_obj(&w);
    else if (format == GET_TEXT && only < 0)
        fd_printf_stdout("%s%*sVALUE\n", "NAME", (int)(width - 4 + 2), "");
    int first = 1;
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++) {
        const char *key = cli_pref_name(i);
        if (!selected(i, only))
            continue;
        enum cli_value_type type = cli_pref_value(value, sizeof value, i, p, st);
        if (format == GET_JSON) {
            json_key(&w, key);
            if (type == CLI_VALUE_BOOL)
                json_bool(&w, !strcmp(value, "true"));
            else
                json_str(&w, value, strlen(value));
        } else if (format == GET_FLAGS) {
            size_t n = cli_pref_flag(flag, sizeof flag, key, value, type);
            if (!first)
                cli_out(LIT(" "));
            cli_out(flag, n);
            first = 0;
        } else if (only >= 0)
            fd_printf_stdout("%s\n", value);
        else
            fd_printf_stdout("%s%*s%s\n", key, (int)(width - strlen(key) + 2), "", value);
    }
    if (format == GET_JSON) {
        json_obj_end(&w);
        (void)cli_out_indented(w.buf, w.len, "");
        cli_out(LIT("\n"));
    } else if (format == GET_FLAGS)
        cli_out(LIT("\n"));
    cli_json_body_give();
}

int cli_get(int argc, char **argv)
{
    enum get_format format = GET_TEXT;
    if (cli_flag_bool("json", 0))
        format = GET_JSON;
    else if (cli_flag_bool("set-flags", 0))
        format = GET_FLAGS;
    struct ipn_prefs p;
    if (cli_pref_fetch(&p))
        return 1;
    const struct cli_status *st = cli_get_status(CLI_STATUS_WITH_PEERS);
    if (!st)
        return 1;
    if (argc > 1) {
        char quoted[1024];
        flag_quote_args(quoted, sizeof quoted, argc, argv);
        return cli_fail("too many arguments: %s", quoted);
    }
    const char *name = argc && strcmp(argv[0], "all") != 0 ? argv[0] : NULL;
    int only = name ? find(name) : -1;
    if (name && only < 0)
        return cli_fail("unknown setting \"%s\"; see \"tailscale set --help\" for valid settings",
                        name);
    output(&p, st, only, format);
    return 0;
}

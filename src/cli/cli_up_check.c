/* Detect unmentioned preference changes and print the reference's recovery command. */
/* After Tailscale cmd/tailscale/cli/up.go, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "base/flag.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_catalog.h"
#include "cli/cli_frame.h"
#include "cli/cli_prefs.h"
#include "cli/cli_status.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int cli_login_synonym(const char *url)
{
    return !strcmp(url, CLI_LOGIN_URL) || !strcmp(url, TS_DEFAULT_CONTROL_URL);
}

enum {
    EXPLICIT_FLAGS_MAX = 1536
};

/* The revert advice repeats the given arguments. Return NULL on overflow. */
static const char *record_given_flags(char out[EXPLICIT_FLAGS_MAX], const char *command)
{
    *out = 0;
    struct cli_command c;
    cli_catalog_command(cli_catalog_child(0, command), &c);
    size_t n = 0;
    for (unsigned i = 0; i < c.nflags; i++) {
        struct cli_catalog_flag f;
        char name[96], duration[FMT_DURATION_MAX];
        cli_catalog_flag(c.first_flag + i, &f);
        cli_catalog_text(f.name, name, sizeof name);
        if (!cli_flag_given(name))
            continue;
        enum cli_value_type type = flag_is_bool(f.type) ? CLI_VALUE_BOOL : CLI_VALUE_TEXT;
        const char *value;
        if (type == CLI_VALUE_BOOL)
            value = cli_flag_bool(name, 0) ? "true" : "false";
        else if (f.type == FLAG_DURATION) {
            fmt_duration(duration, sizeof duration, cli_flag_int(name, 0));
            value = duration;
        } else
            value = cli_flag_str(name, "");
        size_t room = EXPLICIT_FLAGS_MAX - n - 1; /* after the separating space */
        size_t len = cli_pref_flag(out + n + 1, room, name, value, type);
        if (len >= room)
            return NULL;
        out[n] = ' ';
        n += 1 + len;
    }
    return out;
}

int cli_up_reverts(struct ipn_prefs *p, const struct ipn_prefs *cur,
                   const struct cli_pref_input *input, const struct cli_status *st,
                   const char *command)
{
    if (!*cur->control_url)
        return 0;
    const char *user = getenv("USER");
    if (!input->text[CLI_PREF_OPERATOR] && user && !strcmp(cur->operator_user, user))
        memcpy(p->operator_user, cur->operator_user, sizeof p->operator_user);
    static char old[IPN_ROUTES_JSON], fresh[IPN_ROUTES_JSON];
    char missing[1536] = "";
    size_t n = 0;
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++) {
        if (!cli_pref_is_up(i) || cli_pref_given(input, i))
            continue;
        enum cli_value_type type = cli_pref_value(old, sizeof old, i, cur, st);
        (void)cli_pref_value(fresh, sizeof fresh, i, p, st);
        if (i == CLI_PREF_EXIT_NODE) {
            cli_pref_exit_ip(old, sizeof old, cur, st);
            cli_pref_exit_ip(fresh, sizeof fresh, p, st);
        }
        if (!strcmp(old, fresh) ||
            (i == CLI_PREF_LOGIN_SERVER && cli_login_synonym(old) && cli_login_synonym(fresh)) ||
            (i == CLI_PREF_STATEFUL_FILTERING && !strcmp(old, "true") && !strcmp(fresh, "false")))
            continue;
        if (n + 1 >= sizeof missing)
            return cli_fail("too many non-default settings");
        missing[n++] = ' ';
        n += cli_pref_flag(missing + n, sizeof missing - n, cli_pref_name(i), old, type);
        if (n >= sizeof missing)
            return cli_fail("too many non-default settings");
    }
    if (!n)
        return 0;
    char flags[EXPLICIT_FLAGS_MAX];
    const char *explicit_flags = command ? record_given_flags(flags, command) : NULL;
    int failed = explicit_flags
        ? cli_fail("Error: changing settings via 'tailscale up' requires mentioning all\n"
                   "non-default flags. To proceed, either re-run your command with --reset or\n"
                   "use the command below to explicitly mention the current value of\n"
                   "all non-default settings:\n\n\ttailscale up%s%s\n",
                   explicit_flags, missing)
        : cli_fail("too many flags");
    crypto_wipe(flags, sizeof flags);
    return failed;
}

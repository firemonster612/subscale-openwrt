/* Emit the callback candidates backed by LocalAPI status and login profiles. */
/* After cmd/tailscale/cli/{nc,set,switch}.go. Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "cli/cli_completion.h"
#include "cli/cli_profiles.h"
#include "cli/cli_status.h"
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

static void line(const char *text, bool descs)
{
    size_t n = strcspn(text, descs ? "\n\r" : "\n\r\t");
    if (n && *text != '\t') {
        write_all(1, text, n);
        write_all(1, LIT("\n"));
    }
}

void cli_completion_peers(const struct cli_status *status, bool exit_only, bool descs)
{
    for (size_t i = 0; i < status->npeers; i++) {
        const struct cli_peer *p = &status->peers[i];
        if (exit_only && !p->exit_node_option)
            continue;
        char name[sizeof p->dns_name];
        size_t n = fmt_copy(name, sizeof name, p->dns_name);
        if (n && name[n - 1] == '.')
            name[n - 1] = 0;
        line(name, descs);
    }
}

enum profile_field {
    PROFILE_ID,
    PROFILE_TAILNET,
    PROFILE_NAME,
    PROFILE_FIELDS
};

static const char *profile_word(const struct cli_profile *p, enum profile_field field)
{
    if (field == PROFILE_ID)
        return p->id;
    if (field == PROFILE_TAILNET)
        return cli_profile_tailnet(p);
    return p->name;
}

/* The first occurrence wins, scanning all IDs, then all tailnets, then all
 * account names. Walk the borrowed list again instead of retaining strings. */
static bool seen_profile_word(const struct cli_profiles *profiles, enum profile_field field,
                              size_t before, const char *word)
{
    for (enum profile_field f = PROFILE_ID; f <= field; f++) {
        size_t cursor = 0;
        struct cli_profile p;
        while ((f != field || cursor < before) && cli_profiles_next(profiles, &cursor, &p))
            if (!strcmp(profile_word(&p, f), word))
                return true;
    }
    return false;
}

static void profile_line(const struct cli_profile *p, const char *word, bool descs)
{
    if (!descs) {
        line(word, false);
        return;
    }
    char text[sizeof p->display * 2 + sizeof p->name + sizeof p->id +
              sizeof "\tid: , tailnet: , account: "];
    fmt(text, sizeof text, "%s\tid: %s, tailnet: %s, account: %s", word, p->id,
        cli_profile_tailnet(p), p->name);
    line(text, true);
}

void cli_completion_profiles(const struct cli_profiles *profiles, bool descs)
{
    for (enum profile_field f = PROFILE_ID; f < PROFILE_FIELDS; f++) {
        size_t cursor = 0, before = 0;
        struct cli_profile p;
        while (cli_profiles_next(profiles, &cursor, &p)) {
            const char *word = profile_word(&p, f);
            if (*word && !seen_profile_word(profiles, f, before, word))
                profile_line(&p, word, descs);
            before = cursor;
        }
    }
}

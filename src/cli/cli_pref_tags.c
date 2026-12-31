/* --advertise-tags: comma-separated tags, each checked as tailcfg.CheckTag does, into
 * Prefs.AdvertiseTags.
 * After Tailscale cmd/tailscale/cli, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "base/ascii.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_prefs.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <string.h>

static const char tag_prefix[] = "tag:";

/* tailcfg.CheckTag's message for the tag added (the prefix the CLI adds, or "") then n bytes
 * of text, or NULL when it is valid. CheckTag has no length limit. */
static const char *check_tag(const char *added, const char *text, size_t n)
{
    if (!*added) {
        size_t prefix = sizeof tag_prefix - 1;
        if (n < prefix || strncmp(text, tag_prefix, prefix) != 0)
            return "tags must start with 'tag:'";
        text += prefix;
        n -= prefix;
    }
    if (!n)
        return "tag names must not be empty";
    if (!ascii_is_alpha(*text))
        return "tag names must start with a letter, after 'tag:'";
    for (size_t i = 0; i < n; i++)
        if (!ascii_is_alnum(text[i]) && text[i] != '-')
            return "tag names can only contain numbers, letters, or dashes";
    return NULL;
}

int cli_pref_tags(struct ipn_prefs *p, const char *text)
{
    struct ipn_prefs_list tags;
    ipn_prefs_list_start(&tags, p, IPF_ADVERTISE_TAGS);
    while (*text) {
        size_t n = strcspn(text, ",");
        if (text[n] == ',' && !text[n + 1])
            return cli_fail("tag: \"tag:\": tag names must not be empty");
        const char *added = memchr(text, ':', n) ? "" : tag_prefix;
        const char *error = check_tag(added, text, n);
        if (error)
            return cli_fail("tag: \"%s%.*s\": %s", added, (int)n, text, error);
        /* The AdvertiseTags pref holds all tags in IPN_TAGS_JSON bytes, so no longer one fits. */
        char tag[IPN_TAGS_JSON];
        if (fmt(tag, sizeof tag, "%s%.*s", added, (int)n, text) >= sizeof tag)
            return cli_fail("advertised tags exceed CLI limit");
        ipn_prefs_list_add(&tags, tag, strlen(tag));
        text += n;
        if (*text)
            text++;
    }
    return ipn_prefs_list_finish(&tags) ? cli_fail("advertised tags exceed CLI limit") : 0;
}

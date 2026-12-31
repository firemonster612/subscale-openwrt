/* Shared preference values for set, get, and up's accidental-revert check. */
#ifndef SUBSCALE_CLI_PREFS_H
#define SUBSCALE_CLI_PREFS_H
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>
struct cli_status;
/* How cli_pref_value's text reads: a boolean is "true" or "false". */
enum cli_value_type {
    CLI_VALUE_TEXT,
    CLI_VALUE_BOOL
};
enum cli_pref_mode {
    CLI_PREF_UP,
    CLI_PREF_SET
};
/* The preference flags of up and set, in get's output order. */
enum cli_pref {
    CLI_PREF_ACCEPT_DNS,
    CLI_PREF_ACCEPT_ROUTES,
    CLI_PREF_ADVERTISE_CONNECTOR,
    CLI_PREF_ADVERTISE_EXIT_NODE,
    CLI_PREF_ADVERTISE_ROUTES,
    CLI_PREF_ADVERTISE_TAGS,
    CLI_PREF_AUTO_UPDATE,
    CLI_PREF_EXIT_NODE,
    CLI_PREF_EXIT_NODE_ALLOW_LAN_ACCESS,
    CLI_PREF_HOSTNAME,
    CLI_PREF_LOGIN_SERVER,
    CLI_PREF_NETFILTER_MODE,
    CLI_PREF_NICKNAME,
    CLI_PREF_OPERATOR,
    CLI_PREF_RELAY_SERVER_PORT,
    CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS,
    CLI_PREF_REMOTE_CONFIG,
    CLI_PREF_REPORT_POSTURE,
    CLI_PREF_SHIELDS_UP,
    CLI_PREF_SNAT_SUBNET_ROUTES,
    CLI_PREF_SSH,
    CLI_PREF_STATEFUL_FILTERING,
    CLI_PREF_SYNC,
    CLI_PREF_UPDATE_CHECK,
    CLI_PREF_WEBCLIENT,
    CLI_PREF_COUNT
};
/* The flags a command was given, by enum cli_pref: a string flag's text, NULL when not
 * given, and a bool flag's value as an opt.Bool, OPT_UNSET when not given. */
struct cli_pref_input {
    const char *text[CLI_PREF_COUNT];
    uint8_t on[CLI_PREF_COUNT];
};
static inline int cli_pref_given(const struct cli_pref_input *input, enum cli_pref i)
{
    return input->text[i] || input->on[i] != OPT_UNSET;
}
/* isLoginServerSynonym: the two URLs of Tailscale's own control server. */
#define CLI_LOGIN_URL "https://login.tailscale.com"
int cli_login_synonym(const char *url);
/* --advertise-tags into p's AdvertiseTags, each with "tag:" added when it has no colon; 0, or
 * cli_fail's 1 with tailcfg.CheckTag's error. */
int cli_pref_tags(struct ipn_prefs *p, const char *text);
/* --relay-server-port and --relay-server-static-endpoints (sorted, deduplicated). */
int cli_pref_relay_port(struct ipn_prefs *p, const char *value);
int cli_pref_relay_endpoints(struct ipn_prefs *p, const char *value);
void cli_pref_read(struct cli_pref_input *input, enum cli_pref_mode mode);
/* Converts supplied values and builds the edit mask; returns a CLI exit code. */
int cli_pref_build(struct ipn_prefs *p, uint8_t *mask, const struct cli_pref_input *input,
                   const struct cli_status *status, enum cli_pref_mode mode);
void cli_pref_mark(uint8_t *mask, enum cli_pref i);
const char *cli_pref_name(enum cli_pref i);
/* The printable value, resolving exit-node IDs with status. */
enum cli_value_type cli_pref_value(char *out, size_t cap, enum cli_pref i,
                                   const struct ipn_prefs *p, const struct cli_status *status);
/* Resolved address only, without an automatic selection expression. */
void cli_pref_exit_ip(char *out, size_t cap, const struct ipn_prefs *p,
                      const struct cli_status *st);
int cli_pref_is_up(enum cli_pref i);
/* Whether set and get accept the flag; up-only flags are not. */
int cli_pref_settable(enum cli_pref i);
int cli_pref_visible(enum cli_pref i);
int cli_pref_fetch(struct ipn_prefs *p);
int cli_pref_check(const struct ipn_prefs *p);
/* Shell spelling shared by get --set-flags and the accidental-revert suggestion.
 * Returns its length, or a value >= cap when the buffer is too small. */
size_t cli_pref_flag(char *out, size_t cap, const char *name, const char *value,
                     enum cli_value_type type);
/* up's check for settings it would revert unmentioned: 0, or cli_fail's 1 with the command
 * that keeps them, repeating the given flags for the named command. */
int cli_up_reverts(struct ipn_prefs *p, const struct ipn_prefs *cur,
                   const struct cli_pref_input *input, const struct cli_status *st,
                   const char *command);
#endif

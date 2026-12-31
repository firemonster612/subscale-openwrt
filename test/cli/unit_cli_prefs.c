/* Preference flags: conversion into Prefs, printed values and up's revert check. */
#define _POSIX_C_SOURCE 200809L
#include "../prefs/routes_fixture.h"
#include "../support/check.h"
#include "cli/cli.h"
#include "cli/cli_dns_name.h"
#include "cli/cli_prefs.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "prefs/netfilter_mode.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static struct cli_status status;

static int build_input(struct ipn_prefs *p, const struct cli_pref_input *input)
{
    ipn_prefs_mask mask = {0};
    ipn_prefs_default(p, IPN_ROUTES_STAGED);
    return cli_pref_build(p, mask, input, &status, CLI_PREF_SET);
}
static int build(struct ipn_prefs *p, enum cli_pref i, const char *text)
{
    struct cli_pref_input input = {0};
    input.text[i] = text;
    return build_input(p, &input);
}
static int build_bool(struct ipn_prefs *p, enum cli_pref i, uint8_t on)
{
    struct cli_pref_input input = {0};
    input.on[i] = on;
    return build_input(p, &input);
}

/* Each plain flag kind lands in its own Prefs member: booleans, negated booleans, opt.Bool
 * (negated too) and bounded strings. */
static void scalars(void)
{
    struct ipn_prefs p;
    CHECK(build_bool(&p, CLI_PREF_SHIELDS_UP, OPT_TRUE) == 0 && p.shields_up == 1);
    CHECK(build_bool(&p, CLI_PREF_ACCEPT_DNS, OPT_FALSE) == 0 && p.corp_dns == 0);
    CHECK(build_bool(&p, CLI_PREF_SNAT_SUBNET_ROUTES, OPT_FALSE) == 0 && p.no_snat == 1);
    CHECK(build_bool(&p, CLI_PREF_AUTO_UPDATE, OPT_TRUE) == 0 && p.auto_update.apply == OPT_TRUE);
    CHECK(build_bool(&p, CLI_PREF_AUTO_UPDATE, OPT_FALSE) == 0 && p.auto_update.apply == OPT_FALSE);
    CHECK(build_bool(&p, CLI_PREF_STATEFUL_FILTERING, OPT_TRUE) == 0 &&
          p.no_stateful_filtering == OPT_FALSE);
    CHECK(build_bool(&p, CLI_PREF_UPDATE_CHECK, OPT_FALSE) == 0 && p.auto_update.check == 0);
    CHECK(build_bool(&p, CLI_PREF_ADVERTISE_CONNECTOR, OPT_TRUE) == 0 &&
          p.app_connector.advertise == 1);
    CHECK(build(&p, CLI_PREF_HOSTNAME, "box") == 0 && !strcmp(p.hostname, "box"));
    char name[sizeof p.profile_name + 1];
    memset(name, 'n', sizeof name - 1);
    name[sizeof name - 1] = 0;
    CHECK(build(&p, CLI_PREF_NICKNAME, name) == 1);
    name[sizeof name - 2] = 0;
    CHECK(build(&p, CLI_PREF_NICKNAME, name) == 0 && !strcmp(p.profile_name, name));
    CHECK(build(&p, CLI_PREF_NETFILTER_MODE, "on") == 0 && p.netfilter_mode == NETFILTER_ON);
}

static void tags(void)
{
    struct ipn_prefs p;
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "server,tag:db-2") == 0);
    CHECK_STR(p.raw_advertise_tags, "[\"tag:server\",\"tag:db-2\"]");
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "server,") == 1);
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "tag:") == 1);
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "tag:2x") == 1);
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "tag:a_b") == 1);
    CHECK(build(&p, CLI_PREF_ADVERTISE_TAGS, "user:a") == 1);
}

static void relay(void)
{
    struct ipn_prefs p;
    CHECK(build(&p, CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS,
                "[::1]:2,1.2.3.4:5,1.2.3.4:5,1.2.3.4:1") == 0);
    CHECK_STR(p.raw_relay_server_static_endpoints, "[\"1.2.3.4:1\",\"1.2.3.4:5\",\"[::1]:2\"]");
    CHECK(build(&p, CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS, "1.2.3.4") == 1);
    CHECK(build(&p, CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS, "::1:2") == 1);
    CHECK(build(&p, CLI_PREF_RELAY_SERVER_PORT, "41641") == 0);
    CHECK(p.relay_server_port.set && p.relay_server_port.value == 41641);
    CHECK(build(&p, CLI_PREF_RELAY_SERVER_PORT, "65536") == 1);
}

static void expect_value(const struct ipn_prefs *p, enum cli_pref i, const char *want,
                         enum cli_value_type type)
{
    char out[128];
    CHECK(cli_pref_value(out, sizeof out, i, p, NULL) == type);
    CHECK_STR(out, want);
}

static void values(void)
{
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++)
        CHECK(cli_pref_name(i));
    expect_value(&p, CLI_PREF_ACCEPT_DNS, "true", CLI_VALUE_BOOL);
    expect_value(&p, CLI_PREF_SNAT_SUBNET_ROUTES, "true", CLI_VALUE_BOOL);
    expect_value(&p, CLI_PREF_STATEFUL_FILTERING, "false", CLI_VALUE_BOOL);
    expect_value(&p, CLI_PREF_NETFILTER_MODE, "on", CLI_VALUE_TEXT);
    routes_fixture_set(&p, "[\"0.0.0.0/0\",\"::/0\",\"0.0.0.0/0\",\"10.0.0.0/8\"]");
    expect_value(&p, CLI_PREF_ADVERTISE_ROUTES, "10.0.0.0/8", CLI_VALUE_TEXT);
    expect_value(&p, CLI_PREF_ADVERTISE_EXIT_NODE, "true", CLI_VALUE_BOOL);
    strcpy(p.auto_exit_node, "any");
    expect_value(&p, CLI_PREF_EXIT_NODE, "auto:any", CLI_VALUE_TEXT);
    p.relay_server_port = (struct ipn_relay_port){.value = 41641, .set = 1};
    expect_value(&p, CLI_PREF_RELAY_SERVER_PORT, "41641", CLI_VALUE_TEXT);
    strcpy(p.hostname, "box");
    expect_value(&p, CLI_PREF_HOSTNAME, "box", CLI_VALUE_TEXT);
}

static void up_reverts(void)
{
    struct ipn_prefs cur, p;
    struct cli_pref_input input = {0};
    ipn_prefs_default(&cur, IPN_ROUTES_COMMITTED);
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    strcpy(cur.control_url, CLI_LOGIN_URL);
    strcpy(p.control_url, TS_DEFAULT_CONTROL_URL);
    cur.no_stateful_filtering = OPT_FALSE; /* true -> false is not a revert */
    CHECK(setenv("USER", "alice", 1) == 0);
    strcpy(cur.operator_user, "alice");
    CHECK(cli_up_reverts(&p, &cur, &input, NULL, NULL) == 0); /* nothing to repeat */
    CHECK_STR(p.operator_user, "alice");
    cur.shields_up = 1;
    CHECK(cli_up_reverts(&p, &cur, &input, NULL, "") == 1);
    CHECK(cli_up_reverts(&p, &cur, &input, NULL, NULL) == 1); /* given flags did not fit */
    CHECK_STR(cli_error_text(), "too many flags");
    input.on[CLI_PREF_SHIELDS_UP] = OPT_FALSE;
    CHECK(cli_up_reverts(&p, &cur, &input, NULL, "") == 0);
}

int main(void)
{
    scalars();
    tags();
    relay();
    values();
    up_reverts();
    CHECK(cli_dns_hostname_valid("foo..") == 1);
    char out[128];
    memset(out, '!', sizeof out);
    CHECK(cli_pref_flag(out, 4, "advertise-routes", "x", 0) >= 4);
    for (size_t i = 4; i < sizeof out; i++)
        CHECK(out[i] == '!');
    return 0;
}

/* Convert reference flag names to Prefs values and MaskedPrefs edits, and back: the flag
 * table, reading the flags, converting them to Prefs, displaying a Prefs value as its flag's,
 * and spelling a flag for a shell. */
/* After Tailscale cmd/tailscale/cli, BSD-3-Clause, Copyright Tailscale Inc & contributors. */
#include "cli/cli_prefs.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_exit.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "prefs/ipn_prefs.h"
#include "prefs/netfilter_mode.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The flag table. How a flag's value becomes Prefs: scalar() stores the plain kinds, AS_BOOL
 * to AS_STRING, into the member their row names; cli_pref_build converts the others after
 * them. */
enum pref_flag_type {
    AS_BOOL,
    AS_NEGATE,
    AS_OPT,
    AS_OPT_NEGATE,
    AS_STRING,
    AS_EXIT_ADV,
    AS_RELAY_PORT,
    AS_RELAY_ENDPOINTS,
    AS_TAGS,
    AS_ROUTES,
    AS_EXIT_NODE,
    AS_NETFILTER
};
enum {
    ROW_UP = 1,
    ROW_HIDDEN = 2,
    ROW_UP_ONLY = 4
};
/* field is the member a flag stores into. A plain flag's row names it by its kind's id
 * (prefs/ipn_prefs.h), so a row storing into a member of another type fails to compile;
 * every kind's id equals the member's IPF_ id, which mask and list code read as any. */
struct pref_flag {
    const char *name;
    union {
        enum ipn_prefs_id any;
        enum ipn_prefs_bool_id boolean;
        enum ipn_prefs_opt_id opt;
        enum ipn_prefs_str_id str;
    } field;
    uint8_t type, flags;
};
_Static_assert(sizeof(enum ipn_prefs_bool_id) == sizeof(enum ipn_prefs_id) &&
                   sizeof(enum ipn_prefs_opt_id) == sizeof(enum ipn_prefs_id) &&
                   sizeof(enum ipn_prefs_str_id) == sizeof(enum ipn_prefs_id),
               "a kind's id reads back as its IPF_ id");
#define BOOL_FLAG(name, id, flags) {name, {.boolean = IPB_##id}, AS_BOOL, flags}
#define NEGATED_FLAG(name, id, flags) {name, {.boolean = IPB_##id}, AS_NEGATE, flags}
#define OPT_FLAG(name, id, flags) {name, {.opt = IPO_##id}, AS_OPT, flags}
#define NEGATED_OPT_FLAG(name, id, flags) {name, {.opt = IPO_##id}, AS_OPT_NEGATE, flags}
#define STRING_FLAG(name, id, flags) {name, {.str = IPS_##id}, AS_STRING, flags}
#define CONVERTED_FLAG(name, id, type, flags) {name, {.any = IPF_##id}, type, flags}
static const struct pref_flag pref_flags[CLI_PREF_COUNT] = {
    [CLI_PREF_ACCEPT_DNS] = BOOL_FLAG("accept-dns", CORP_DNS, ROW_UP),
    [CLI_PREF_ACCEPT_ROUTES] = BOOL_FLAG("accept-routes", ROUTE_ALL, ROW_UP),
    [CLI_PREF_ADVERTISE_CONNECTOR] =
        BOOL_FLAG("advertise-connector", APP_CONNECTOR_ADVERTISE, ROW_UP),
    [CLI_PREF_ADVERTISE_EXIT_NODE] =
        CONVERTED_FLAG("advertise-exit-node", ADVERTISE_ROUTES, AS_EXIT_ADV, ROW_UP),
    [CLI_PREF_ADVERTISE_ROUTES] =
        CONVERTED_FLAG("advertise-routes", ADVERTISE_ROUTES, AS_ROUTES, ROW_UP),
    [CLI_PREF_ADVERTISE_TAGS] = CONVERTED_FLAG("advertise-tags", ADVERTISE_TAGS, AS_TAGS,
                                               ROW_UP | ROW_HIDDEN | ROW_UP_ONLY),
    [CLI_PREF_AUTO_UPDATE] = OPT_FLAG("auto-update", AUTO_UPDATE_APPLY, 0),
    [CLI_PREF_EXIT_NODE] = CONVERTED_FLAG("exit-node", EXIT_NODE_IP, AS_EXIT_NODE, ROW_UP),
    [CLI_PREF_EXIT_NODE_ALLOW_LAN_ACCESS] =
        BOOL_FLAG("exit-node-allow-lan-access", EXIT_NODE_ALLOW_LAN_ACCESS, ROW_UP),
    [CLI_PREF_HOSTNAME] = STRING_FLAG("hostname", HOSTNAME, ROW_UP),
    [CLI_PREF_LOGIN_SERVER] =
        STRING_FLAG("login-server", CONTROL_URL, ROW_UP | ROW_HIDDEN | ROW_UP_ONLY),
    [CLI_PREF_NETFILTER_MODE] =
        CONVERTED_FLAG("netfilter-mode", NETFILTER_MODE, AS_NETFILTER, ROW_UP),
    [CLI_PREF_NICKNAME] = STRING_FLAG("nickname", PROFILE_NAME, 0),
    [CLI_PREF_OPERATOR] = STRING_FLAG("operator", OPERATOR_USER, ROW_UP),
    [CLI_PREF_RELAY_SERVER_PORT] =
        CONVERTED_FLAG("relay-server-port", RELAY_SERVER_PORT, AS_RELAY_PORT, 0),
    [CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS] = CONVERTED_FLAG(
        "relay-server-static-endpoints", RELAY_SERVER_STATIC_ENDPOINTS, AS_RELAY_ENDPOINTS, 0),
    [CLI_PREF_REMOTE_CONFIG] = BOOL_FLAG("remote-config", REMOTE_CONFIG, ROW_HIDDEN),
    [CLI_PREF_REPORT_POSTURE] = BOOL_FLAG("report-posture", POSTURE_CHECKING, ROW_UP),
    [CLI_PREF_SHIELDS_UP] = BOOL_FLAG("shields-up", SHIELDS_UP, ROW_UP),
    [CLI_PREF_SNAT_SUBNET_ROUTES] = NEGATED_FLAG("snat-subnet-routes", NO_SNAT, ROW_UP),
    [CLI_PREF_SSH] = BOOL_FLAG("ssh", RUN_SSH, ROW_UP),
    [CLI_PREF_STATEFUL_FILTERING] =
        NEGATED_OPT_FLAG("stateful-filtering", NO_STATEFUL_FILTERING, ROW_UP),
    [CLI_PREF_SYNC] = OPT_FLAG("sync", SYNC, ROW_HIDDEN),
    [CLI_PREF_UPDATE_CHECK] = BOOL_FLAG("update-check", AUTO_UPDATE_CHECK, 0),
    [CLI_PREF_WEBCLIENT] = BOOL_FLAG("webclient", RUN_WEB_CLIENT, 0),
};

/* Whether the flag is a bool flag, whose input is an opt.Bool rather than text. */
static int boolean_flag(enum pref_flag_type type)
{
    switch (type) {
    case AS_BOOL:
    case AS_NEGATE:
    case AS_OPT:
    case AS_OPT_NEGATE:
    case AS_EXIT_ADV:
        return 1;
    case AS_STRING:
    case AS_RELAY_PORT:
    case AS_RELAY_ENDPOINTS:
    case AS_TAGS:
    case AS_ROUTES:
    case AS_EXIT_NODE:
    case AS_NETFILTER:
        return 0;
    }
    return 0;
}

const char *cli_pref_name(enum cli_pref i)
{
    return pref_flags[i].name;
}
void cli_pref_mark(uint8_t *mask, enum cli_pref i)
{
    ipn_prefs_mark(mask, pref_flags[i].field.any);
    if (pref_flags[i].type == AS_EXIT_NODE)
        mask[IPF_EXIT_NODE_ID] = 1;
}
int cli_pref_is_up(enum cli_pref i)
{
    return (pref_flags[i].flags & ROW_UP) != 0;
}
int cli_pref_settable(enum cli_pref i)
{
    return !(pref_flags[i].flags & ROW_UP_ONLY);
}
int cli_pref_visible(enum cli_pref i)
{
    return !(pref_flags[i].flags & ROW_HIDDEN);
}

/* Reading the flags a command was given. */
void cli_pref_read(struct cli_pref_input *input, enum cli_pref_mode mode)
{
    memset(input, 0, sizeof *input);
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++) {
        const struct pref_flag *f = &pref_flags[i];
        if (mode == CLI_PREF_UP ? !cli_pref_is_up(i) : !cli_pref_settable(i))
            continue;
        if (!cli_flag_given(f->name))
            continue;
        if (boolean_flag(f->type))
            input->on[i] = cli_flag_bool(f->name, 0) ? OPT_TRUE : OPT_FALSE;
        else
            input->text[i] = cli_flag_str(f->name, NULL);
    }
}

int cli_pref_fetch(struct ipn_prefs *p)
{
    struct lc_response r;
    if (lc_get("/localapi/v0/prefs", &r))
        return 1;
    ipn_prefs_clear(p, IPN_ROUTES_COMMITTED);
    return ipn_prefs_parse(p, NULL, r.body, r.len) ? cli_fail("invalid prefs JSON") : 0;
}

int cli_pref_check(const struct ipn_prefs *p)
{
    struct json_w w;
    struct lc_response r;
    cli_json_body_take(&w);
    ipn_prefs_write(&w, p, IPN_PREFS_RAW, NULL);
    if (w.overflow) {
        cli_json_body_give();
        return cli_fail("preferences JSON is too large");
    }
    int code = lc_post("/localapi/v0/check-prefs", w.buf, w.len, 200, &r);
    cli_json_body_give();
    if (code)
        return 1;
    char error[2048];
    cli_json_text(lc_json(&r), "Error", error, sizeof error);
    return *error ? cli_fail("%s", error) : 0;
}

/* Converting the flags' values to Prefs. */
static int scalar(struct ipn_prefs *p, const struct cli_pref_input *input, enum cli_pref i)
{
    const struct pref_flag *f = &pref_flags[i];
    int on = input->on[i] == OPT_TRUE;
    switch ((enum pref_flag_type)f->type) {
    case AS_BOOL:
        ipn_prefs_set_bool(p, f->field.boolean, on);
        return 0;
    case AS_NEGATE:
        ipn_prefs_set_bool(p, f->field.boolean, !on);
        return 0;
    case AS_OPT:
        ipn_prefs_set_opt(p, f->field.opt, input->on[i]);
        return 0;
    case AS_OPT_NEGATE:
        ipn_prefs_set_opt(p, f->field.opt, on ? OPT_FALSE : OPT_TRUE);
        return 0;
    case AS_STRING:
        if (ipn_prefs_set_str(p, f->field.str, input->text[i]))
            return cli_fail("value for --%s is too long", f->name);
        return 0;
    case AS_RELAY_PORT:
    case AS_RELAY_ENDPOINTS:
    case AS_EXIT_ADV:
    case AS_TAGS:
    case AS_ROUTES:
    case AS_EXIT_NODE:
    case AS_NETFILTER:
        return 0; /* converted by cli_pref_build after the plain flags */
    }
    return 0;
}

static int netfilter_mode(struct ipn_prefs *p, const char *text)
{
    enum netfilter_mode mode;
    if (netfilter_mode_parse(text, &mode))
        return cli_fail("invalid value --netfilter-mode=\"%s\"", text);
    p->netfilter_mode = mode;
    if (mode == NETFILTER_NODIVERT)
        fd_printf_stdout(
            "Warning: netfilter=nodivert; add iptables calls to ts-* chains manually.\n");
    else if (mode == NETFILTER_OFF)
        fd_printf_stdout("Warning: netfilter=off; configure iptables yourself.\n");
    return 0;
}

static const char *or_default(const char *value, const char *def)
{
    return value ? value : def;
}

int cli_pref_build(struct ipn_prefs *p, uint8_t *mask, const struct cli_pref_input *input,
                   const struct cli_status *st, enum cli_pref_mode mode)
{
    for (unsigned i = 0; i < CLI_PREF_COUNT; i++) {
        if (!cli_pref_given(input, i))
            continue;
        if (scalar(p, input, i))
            return 1;
        cli_pref_mark(mask, i);
    }
    const char *port = input->text[CLI_PREF_RELAY_SERVER_PORT];
    const char *endpoints = input->text[CLI_PREF_RELAY_SERVER_STATIC_ENDPOINTS];
    if ((port && cli_pref_relay_port(p, port)) ||
        (endpoints && cli_pref_relay_endpoints(p, endpoints)))
        return 1;
    if (netfilter_mode(p, or_default(input->text[CLI_PREF_NETFILTER_MODE], "on")))
        return 1;
    struct cli_route_flags routes = {
        .exit_node = or_default(input->text[CLI_PREF_EXIT_NODE], ""),
        .advertise_routes = or_default(input->text[CLI_PREF_ADVERTISE_ROUTES], ""),
    };
    routes.advertise_exit = input->on[CLI_PREF_ADVERTISE_EXIT_NODE] == OPT_TRUE;
    if (cli_route_prefs(p, &routes, st))
        return 1;
    if (mode == CLI_PREF_UP) /* set warns about the prefs it merges */
        cli_warn_snat(p);
    if (*p->auto_exit_node)
        mask[IPF_AUTO_EXIT_NODE] = 1;
    const char *tag_text = or_default(input->text[CLI_PREF_ADVERTISE_TAGS], "");
    if (*tag_text && cli_pref_tags(p, tag_text))
        return 1;
    return 0;
}

/* Displaying a Prefs value as its flag's text. */
/* List pref id as comma-separated text; AdvertiseRoutes omits the exit routes. */
static void list_value(char *out, size_t cap, const struct ipn_prefs *p, enum ipn_prefs_id id)
{
    char item[256];
    size_t cursor = 0, len = 0;
    struct netprefix route;
    *out = 0;
    while (len < cap && ipn_prefs_next_string(p, id, &cursor, item, sizeof item) >= 0) {
        if (id == IPF_ADVERTISE_ROUTES && !prefix_parse(&route, item) &&
            ipn_prefs_is_exit_route(&route))
            continue;
        len += fmt(out + len, cap - len, "%s%s", len ? "," : "", item);
    }
}

void cli_pref_exit_ip(char *out, size_t cap, const struct ipn_prefs *p, const struct cli_status *st)
{
    fmt_copy(out, cap, p->exit_node_ip);
    if (!*out && *p->exit_node_id && st)
        for (size_t k = 0; k < st->npeers; k++)
            if (!strcmp(st->peers[k].id, p->exit_node_id) && st->peers[k].nips)
                (void)netaddr_format(&st->peers[k].ips[0], out, cap);
}

enum cli_value_type cli_pref_value(char *out, size_t cap, enum cli_pref i,
                                   const struct ipn_prefs *p, const struct cli_status *st)
{
    const struct pref_flag *f = &pref_flags[i];
    int boolean = 0;
    switch ((enum pref_flag_type)f->type) {
    case AS_STRING:
        fmt_copy(out, cap, ipn_prefs_get_str(p, f->field.str));
        return CLI_VALUE_TEXT;
    case AS_RELAY_PORT:
        if (p->relay_server_port.set)
            fmt(out, cap, "%u", p->relay_server_port.value);
        else
            fmt_copy(out, cap, "");
        return CLI_VALUE_TEXT;
    case AS_RELAY_ENDPOINTS:
    case AS_TAGS:
    case AS_ROUTES:
        list_value(out, cap, p, f->field.any);
        return CLI_VALUE_TEXT;
    case AS_EXIT_NODE:
        if (*p->auto_exit_node)
            fmt(out, cap, "auto:%s", p->auto_exit_node);
        else
            cli_pref_exit_ip(out, cap, p, st);
        return CLI_VALUE_TEXT;
    case AS_NETFILTER:
        fmt_copy(out, cap, netfilter_mode_name(p->netfilter_mode));
        return CLI_VALUE_TEXT;
    case AS_EXIT_ADV:
        boolean = ipn_prefs_advertises_exit(p);
        break;
    case AS_BOOL:
        boolean = ipn_prefs_get_bool(p, f->field.boolean);
        break;
    case AS_NEGATE:
        boolean = !ipn_prefs_get_bool(p, f->field.boolean);
        break;
    case AS_OPT:
        boolean = ipn_prefs_get_opt(p, f->field.opt) == OPT_TRUE;
        break;
    case AS_OPT_NEGATE:
        boolean = ipn_prefs_get_opt(p, f->field.opt) != OPT_TRUE;
        break;
    }
    fmt_copy(out, cap, boolean ? "true" : "false");
    return CLI_VALUE_BOOL;
}

/* Spelling a flag and its value for a shell. */
size_t cli_pref_flag(char *out, size_t cap, const char *name, const char *value,
                     enum cli_value_type type)
{
    size_t n = fmt(out, cap, "--%s", name);
    if (n >= cap || (type == CLI_VALUE_BOOL && !strcmp(value, "true")))
        return n;
    n += fmt(out + n, cap - n, "=");
    if (n >= cap || !*value)
        return n;
    if (strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-") ==
        strlen(value))
        return n + fmt_copy(out + n, cap - n, value);
    n += fmt(out + n, cap - n, "'");
    for (; *value && n < cap; value++)
        n += fmt(out + n, cap - n, *value == '\'' ? "'\\''" : "%c", *value);
    return n < cap ? n + fmt(out + n, cap - n, "'") : n;
}

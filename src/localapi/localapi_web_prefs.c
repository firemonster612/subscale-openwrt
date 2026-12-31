/* Apply the web client's two masked preference updates through the IPN editor.
 * After Tailscale v1.104.7 client/web/web.go and net/netutil/routes.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "ipn/ipn_appc.h"
#include "localapi/localapi_web_internal.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_routes.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/web_ui.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* Used synchronously on the event loop. */
static struct ipn_prefs web_edit;

static int read_object(struct web_conn *c)
{
    char error[256];
    if (!c->body_len)
        fmt_copy(error, sizeof error, "EOF");
    else if (json_go_error_valid(c->body, c->body_len, error, sizeof error)) {
        if (json_value_object_or_null(c->body, c->body_len))
            return 1;
        fmt_copy(error, sizeof error, "invalid JSON body");
    }
    localapi_web_reply_error(c, 500, error);
    return 0;
}

static int field_bool(const struct web_conn *c, const char *key)
{
    size_t n;
    const char *value = json_value_member(c->body, c->body_len, key, &n);
    if (!value || json_value_is_null(value, n) || IS_LIT(value, n, "false"))
        return 0;
    return IS_LIT(value, n, "true") ? 1 : -1;
}

enum route_field {
    SET_EXIT_NODE,
    SET_ROUTES,
    ADVERTISE_EXIT_NODE,
    USE_EXIT_NODE,
    ADVERTISE_ROUTES,
    ROUTE_FIELD_COUNT,
};

static const char *const route_fields[ROUTE_FIELD_COUNT] = {
    [SET_EXIT_NODE] = "SetExitNode",
    [SET_ROUTES] = "SetRoutes",
    [ADVERTISE_EXIT_NODE] = "AdvertiseExitNode",
    [USE_EXIT_NODE] = "UseExitNode",
    [ADVERTISE_ROUTES] = "AdvertiseRoutes",
};

struct web_route_options {
    int flags[ADVERTISE_EXIT_NODE + 1];
    const char *id, *routes;
    size_t id_len, routes_len;
};

static enum route_field route_field(const char *start, const char *value)
{
    char key[sizeof "AdvertiseExitNode"];
    const char *quoted = memchr(start, '"', (size_t)(value - start));
    size_t len;
    if (quoted &&
        !json_value_string_n(quoted, json_value_end(quoted, (size_t)(value - quoted), 0), key,
                             sizeof key, &len))
        for (unsigned i = 0; i < ROUTE_FIELD_COUNT; i++)
            if (len == strlen(route_fields[i]) && !strncasecmp(key, route_fields[i], len))
                return (enum route_field)i;
    return ROUTE_FIELD_COUNT;
}

static const char *read_route_field(struct web_route_options *opt, enum route_field field,
                                    const char *value, size_t len, const char **kind, size_t *index)
{
    *kind = json_value_kind(value);
    const int is_null = json_value_is_null(value, len);
    if (field <= ADVERTISE_EXIT_NODE) {
        if (is_null)
            return NULL;
        if (*value != 't' && *value != 'f')
            return "bool";
        opt->flags[field] = *value == 't';
    } else if (field == USE_EXIT_NODE) {
        if (is_null)
            return NULL;
        if (*value != '"')
            return "tailcfg.StableNodeID";
        opt->id = value;
        opt->id_len = len;
    } else {
        if (!is_null && *value != '[')
            return "[]string";
        size_t cursor = 0, n;
        const char *item;
        for (size_t i = 0; !is_null && (item = json_value_item(value, len, &cursor, &n)); i++)
            if (*item != '"' && !json_value_is_null(item, n)) {
                *kind = json_value_kind(item);
                *index = i;
                return "string";
            }
        opt->routes = is_null ? NULL : value;
        opt->routes_len = is_null ? 0 : len;
    }
    return NULL;
}

static int read_route_options(struct web_conn *c, struct web_route_options *opt)
{
    if (!read_object(c))
        return 0;
    size_t cursor = 0, n, start = 0;
    const char *value;
    while ((value = json_value_item(c->body, c->body_len, &cursor, &n))) {
        const enum route_field field = route_field(c->body + start, value);
        start = cursor;
        if (field == ROUTE_FIELD_COUNT)
            continue;
        const char *kind;
        size_t index = SIZE_MAX;
        const char *type = read_route_field(opt, field, value, n, &kind, &index);
        if (type) {
            char error[160];
            if (index == SIZE_MAX)
                fmt(error, sizeof error,
                    "json: cannot unmarshal %s into Go struct field postRoutesRequest.%s of type "
                    "%s",
                    kind, route_fields[field], type);
            else
                fmt(error, sizeof error,
                    "json: cannot unmarshal %s into postRoutesRequest.%s.%zu of type %s", kind,
                    route_fields[field], index, type);
            localapi_web_reply_error(c, 500, error);
            return 0;
        }
    }
    return 1;
}

static void finish_edit(struct web_conn *c, const ipn_prefs_mask mask)
{
    const char *error = ipn_edit_prefs(&web_edit, mask);
    if (error)
        localapi_web_reply_error(c, 500, error);
    else
        localapi_web_reply(c, 200, NULL, "", 0);
}

void localapi_web_prefs(struct web_conn *c, unsigned caps)
{
    if (!read_object(c))
        return;
    const int set = field_bool(c, "RunSSHSet");
    const int run = field_bool(c, "RunSSH");
    if (set < 0 || run < 0) {
        localapi_web_reply_error(c, 500, "invalid RunSSH or RunSSHSet");
        return;
    }
    if (set && !(caps & (WEB_CAP_ALL | WEB_CAP_SSH))) {
        localapi_web_reply_error(c, 401, "RunSSHSet not allowed");
        return;
    }
    const ipn_prefs_mask mask = {[IPF_RUN_SSH] = set};
    web_edit.run_ssh = run;
    finish_edit(c, mask);
}

static const char *route_prefix_error(enum ipn_route_error code, const char *text,
                                      const struct netprefix *p, char error[256])
{
    if (code == IPN_ROUTE_FULL)
        return "too many routes to advertise";
    if (code == IPN_ROUTE_INVALID) {
        fmt(error, 256, "\"%s\" is not a valid IP address or CIDR prefix", text);
        return error;
    }
    char have[NETADDR_PREFIX_TEXT_MAX];
    (void)prefix_format(p, have, sizeof have);
    if (code == IPN_ROUTE_VIA_BITS)
        fmt(error, 256, "%s 4-in-6 prefix must be at least a /96", have);
    else if (code == IPN_ROUTE_VIA_SITE)
        fmt(error, 256, "route %s contains invalid site ID %08x; must be 0xffff or less", have,
            be32(p->ip + 8));
    else {
        struct netprefix masked = prefix_masked(p);
        char want[NETADDR_PREFIX_TEXT_MAX];
        (void)prefix_format(&masked, want, sizeof want);
        fmt(error, 256, "%s has non-address bits set; expected %s", have, want);
    }
    return error;
}

static const char *decode_routes(const struct web_route_options *opt, struct ipn_route_list *routes,
                                 char error[256])
{
    size_t cursor = 0, n;
    const char *value;
    while (opt->routes && (value = json_value_item(opt->routes, opt->routes_len, &cursor, &n))) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        struct netprefix p;
        size_t len;
        if (json_value_string_n(value, n, text, sizeof text, &len) || memchr(text, 0, len))
            return route_prefix_error(IPN_ROUTE_INVALID, text, &p, error);
        enum ipn_route_error code = ipn_prefs_routes_parse(routes, &p, text);
        if (!code)
            code = ipn_prefs_routes_check_via(&p);
        if (code)
            return route_prefix_error(code, text, &p, error);
    }
    return NULL;
}

static const char *prepare_routes(const struct web_route_options *opt, int set_routes,
                                  int advertise_exit, char error[256])
{
    size_t count;
    struct ipn_route_list routes = {
        .items = ipn_routes_parse(set_routes ? &web_edit : ipn_current_prefs(), &count)};
    if (set_routes) {
        const char *why = decode_routes(opt, &routes, error);
        if (why)
            return why;
    } else {
        for (size_t i = 0; i < count; i++) {
            struct netprefix p = routes.items[i];
            if (!ipn_prefs_is_exit_route(&p))
                (void)ipn_prefs_routes_insert(&routes, &p);
        }
    }
    const enum ipn_route_error code = ipn_prefs_routes_write(&routes, &web_edit, advertise_exit);
    if (code == IPN_ROUTE_MISSING_V6)
        return "0.0.0.0/0 advertised without its IPv6 counterpart, please also advertise ::/0";
    if (code == IPN_ROUTE_MISSING_V4)
        return "::/0 advertised without its IPv4 counterpart, please also advertise 0.0.0.0/0";
    if (code)
        return "too many routes to advertise";
    if (*web_edit.exit_node_id &&
        (advertise_exit || (routes.count && ipn_prefs_is_exit_route(routes.items))))
        return "cannot use and advertise exit node at same time";
    return NULL;
}

static const char *route_permissions(unsigned caps, int set_exit, int set_routes)
{
    if (set_exit && !(caps & (WEB_CAP_ALL | WEB_CAP_EXIT_NODES)))
        return "SetExitNode not allowed";
    if (set_routes && !(caps & (WEB_CAP_ALL | WEB_CAP_SUBNETS)))
        return "SetRoutes not allowed";
    return NULL;
}

void localapi_web_routes(struct web_conn *c, unsigned caps)
{
    struct web_route_options opt = {0};
    if (!read_route_options(c, &opt))
        return;
    const int set_exit = opt.flags[SET_EXIT_NODE];
    const int set_routes = opt.flags[SET_ROUTES];
    if (!set_exit && !set_routes) {
        localapi_web_reply_error(c, 400, "must specify SetExitNode or SetRoutes");
        return;
    }
    const char *why = route_permissions(caps, set_exit, set_routes);
    if (why) {
        localapi_web_reply_error(c, 401, why);
        return;
    }
    const struct ipn_prefs *p = ipn_current_prefs();
    ipn_prefs_clear(&web_edit, IPN_ROUTES_INPUT);
    const int advertise_exit =
        set_exit ? opt.flags[ADVERTISE_EXIT_NODE] : ipn_prefs_advertises_default(p);
    if (!set_exit)
        fmt_copy(web_edit.exit_node_id, sizeof web_edit.exit_node_id, p->exit_node_id);
    else if (opt.id) {
        size_t len;
        if (json_value_string_n(opt.id, opt.id_len, web_edit.exit_node_id,
                                sizeof web_edit.exit_node_id, &len) ||
            memchr(web_edit.exit_node_id, 0, len)) {
            localapi_web_reply_error(c, 500, "invalid UseExitNode");
            return;
        }
    }
    char error[256];
    why = prepare_routes(&opt, set_routes, advertise_exit, error);
    if (why) {
        localapi_web_reply_error(c, 500, why);
        return;
    }
    ipn_appc_clear_routes();
    const ipn_prefs_mask mask = {[IPF_ADVERTISE_ROUTES] = 1, [IPF_EXIT_NODE_ID] = 1};
    finish_edit(c, mask);
}

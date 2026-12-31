/* Stream web node data and exit-node lists from the daemon's current state.
 * After Tailscale v1.104.7 client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/version.h"
#include "ipn/ipn.h"
#include "ipn/ipn_state.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_web_internal.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/web_ui.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static void exit_node(struct json_w *w, const struct netmap *m, const struct nm_node *n)
{
    size_t len;
    const char *location = exit_node_location(m, n, &len);
    const char *name = netmap_string(m, n->name);
    const char *id = netmap_string(m, n->stable_id);
    json_obj(w);
    json_key_str(w, "ID", id);
    json_key_str(w, "Name", *name ? name : id);
    json_key(w, "Location");
    if (location)
        json_raw(w, location, len);
    else
        json_null(w);
    json_key_bool(w, "Online", n->online == NETMAP_ONLINE);
    json_obj_end(w);
}

static void using_exit_node(struct json_w *w, const struct netmap *m, const struct ipn_prefs *p)
{
    for (const struct nm_node *n = netmap_first(m, netmap_state(m)->peers); n;
         n = netmap_next(m, n))
        if (*p->exit_node_id && !strcmp(p->exit_node_id, netmap_string(m, n->stable_id))) {
            exit_node(w, m, n);
            return;
        }
    json_null(w);
}

static int acl_contains_web_port(const struct netmap *m)
{
    for (const struct nm_filter_group *g = netmap_first(m, netmap_state(m)->filters); g;
         g = netmap_next(m, g))
        for (const struct nm_filter_rule *r = netmap_first(m, g->rules); r; r = netmap_next(m, r))
            for (const struct nm_filter_addr *d = netmap_first(m, r->dsts); d;
                 d = netmap_next(m, d))
                if (d->first_port <= WEB_PORT && d->last_port >= WEB_PORT)
                    return 1;
    return 0;
}

static void profile_network(struct json_w *w, const struct netmap *m)
{
    struct ipn_profile profile = ipn_profile_get(ipn_current_profile_id());
    size_t len = 0, n = 0;
    const char *network =
        profile.json ? json_value_member(profile.json, profile.len, "NetworkProfile", &len) : NULL;
    const char *value = network ? json_value_member(network, len, "MagicDNSName", &n) : NULL;
    char suffix[256];
    json_key(w, "TailnetName");
    if (value)
        json_raw(w, value, n);
    else {
        netmap_magic_dns_suffix(m, suffix, sizeof suffix);
        json_str(w, suffix, strlen(suffix));
    }
    json_key(w, "DomainName");
    value = network ? json_value_member(network, len, "DisplayName", &n) : NULL;
    if (!value || n <= 2)
        value = network ? json_value_member(network, len, "DomainName", &n) : NULL;
    if (value)
        json_raw(w, value, n);
    else {
        const char *domain = netmap_string(m, netmap_state(m)->domain);
        json_str(w, domain, strlen(domain));
    }
}

static void key_ip(struct json_w *w, const char *key, const struct netaddr *ip)
{
    char text[NETADDR_TEXT_MAX] = "";
    if (ip->family)
        (void)netaddr_format(ip, text, sizeof text);
    json_key_str(w, key, text);
}

static void node_fields(struct json_w *w, const struct netmap *m, const struct nm_node *self,
                        const struct nm_node *peer)
{
    const struct nm_hostinfo *hi = netmap_at(m, self->hostinfo);
    const char *name = netmap_string(m, self->name);
    struct netaddr ips[NETADDR_SLOTS] = {0};
    localapi_web_self_addresses(m, peer, ips);
    json_key_str(w, "ID", netmap_string(m, self->stable_id));
    json_key_str(w, "Status", ipn_state_name(ipn_state()));
    json_key(w, "DeviceName");
    json_str(w, name, strcspn(name, "."));
    profile_network(w, m);
    key_ip(w, "IPv4", &ips[NETADDR_V4]);
    key_ip(w, "IPv6", &ips[NETADDR_V6]);
    json_key_str(w, "OS", hi ? netmap_string(m, hi->os) : "linux");
    json_key(w, "IPNVersion");
    json_str(w, TS_VERSION_SHORT, strcspn(TS_VERSION_SHORT, "-"));
    json_key(w, "Profile");
    netmap_json_user(w, m, netmap_user(m, self->user));
    json_key_bool(w, "IsTagged", self->tags.first.off != 0);
    json_key(w, "Tags");
    if (self->tags.first.off)
        netmap_json_texts(w, m, self->tags);
    else
        json_null(w);
    char expiry[40] = "";
    if (self->key_expiry.present && self->key_expiry.sec)
        fmt_time(expiry, sizeof expiry, self->key_expiry.sec - GO_UNIX_OFFSET, 0,
                 self->key_expiry.offset);
    json_key_str(w, "KeyExpiry", expiry);
    json_key_bool(w, "KeyExpired", self->expired);
    json_key_bool(w, "TUNMode", ipn_tun());
    json_key_bool(w, "IsSynology", flag_env_bool("TS_FAKE_SYNOLOGY"));
    json_key_i64(w, "DSMVersion", 0);
    json_key_bool(w, "IsUnraid", 0);
    const char *unraid_token = getenv("UNRAID_CSRF_TOKEN");
    json_key_str(w, "UnraidToken", unraid_token ? unraid_token : "");
    json_key_str(w, "URLPrefix", "");
}

static int approved(const struct netmap *m, const struct nm_node *self, const struct netprefix *p)
{
    for (const struct nm_prefix *r = netmap_first(m, self->allowed_ips); r; r = netmap_next(m, r))
        if (prefix_equal(&r->prefix, p))
            return 1;
    return 0;
}

static void data_tail(struct json_w *w, const struct netmap *map, const struct ipn_prefs *p)
{
    json_key_bool(w, "RunningSSHServer", p->run_ssh);
    size_t len;
    const char *version = UTS_HAS_CLIENTUPDATE ? localapi_shown_client_version(&len) : NULL;
    json_key(w, "ClientVersion");
    if (version)
        localapi_client_version(w, version, len);
    else if (UTS_HAS_CLIENTUPDATE)
        json_raw(w, LIT("{\"RunningLatest\":true}"));
    else
        json_null(w);
    json_key_bool(w, "ACLAllowsAnyIncomingTraffic", map && acl_contains_web_port(map));
    const char *control = *p->control_url ? p->control_url : TS_DEFAULT_CONTROL_URL;
    if (!strcmp(control, TS_DEFAULT_CONTROL_URL))
        control = "https://login.tailscale.com";
    char admin[sizeof p->control_url + sizeof "/admin"];
    fmt(admin, sizeof admin, "%s/admin", control);
    json_key_str(w, "ControlAdminURL", admin);
    json_key_str(w, "LicensesURL", "https://tailscale.com/licenses/tailscale");
    web_ui_features_write(w);
    json_obj_end(w);
}

struct web_data_cursor {
    int64_t viewer;
    size_t route;
    uint8_t started, array;
};

static void data_head(struct json_w *w, const struct netmap *m, const struct nm_node *self,
                      const struct ipn_prefs *p)
{
    static const struct netprefix defaults[2] = {{.family = AF_INET}, {.family = AF_INET6}};
    json_key(w, "UsingExitNode");
    using_exit_node(w, m, p);
    json_key_bool(w, "AdvertisingExitNode", ipn_prefs_advertises_default(p));
    json_key_bool(w, "AdvertisingExitNodeApproved",
                  approved(m, self, &defaults[0]) || approved(m, self, &defaults[1]));
    json_key(w, "AdvertisedRoutes");
}

static int data_step(struct json_w *w, void *ctx)
{
    struct web_data_cursor *at = ctx;
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    const struct ipn_prefs *p = ipn_current_prefs();
    if (!at->started) {
        json_obj(w);
        if (!self) {
            json_obj_end(w);
            return 0;
        }
        node_fields(w, m, self, localapi_node_by_id(m, at->viewer));
        data_head(w, m, self, p);
        at->started = 1;
        return 1;
    }
    struct netprefix route;
    while (self && ipn_prefs_next_route(p, &at->route, &route)) {
        if (ipn_prefs_is_exit_route(&route))
            continue;
        if (!at->array) {
            json_arr(w);
            at->array = 1;
        }
        char prefix[NETADDR_PREFIX_TEXT_MAX];
        (void)prefix_format(&route, prefix, sizeof prefix);
        json_obj(w);
        json_key_str(w, "Route", prefix);
        json_key_bool(w, "Approved", approved(m, self, &route));
        json_obj_end(w);
        return 1;
    }
    if (at->array)
        json_arr_end(w);
    else
        json_null(w);
    data_tail(w, m, p);
    return 0;
}

void localapi_web_data(struct web_conn *c, const struct nm_node *peer)
{
    static const struct localapi_steps steps = {data_step, NULL, "application/json",
                                                JSON_WINDOW_NEWLINE};
    struct web_data_cursor cursor = {.viewer = peer->id};
    _Static_assert(sizeof cursor <= LOCALAPI_STEP_CURSOR_MAX, "web data cursor fits");
    localapi_web_reply_steps(c, &steps, &cursor, sizeof cursor);
}

struct web_exit_cursor {
    int64_t after;
    uint8_t started;
};

static int exits_step(struct json_w *w, void *ctx)
{
    struct web_exit_cursor *at = ctx;
    const struct netmap *m = ipn_netmap();
    const struct nm_node *best = NULL;
    for (const struct nm_node *n = m ? netmap_first(m, netmap_state(m)->peers) : NULL; n;
         n = netmap_next(m, n))
        if (n->id > at->after && (!best || n->id < best->id) && exit_node_offered(m, n))
            best = n;
    if (best) {
        if (!at->started)
            json_arr(w);
        exit_node(w, m, best);
        at->after = best->id;
        at->started = 1;
        return 1;
    }
    if (at->started)
        json_arr_end(w);
    else
        json_null(w);
    return 0;
}

void localapi_web_exit_nodes(struct web_conn *c)
{
    static const struct localapi_steps steps = {exits_step, NULL, "application/json",
                                                JSON_WINDOW_NEWLINE};
    struct web_exit_cursor cursor = {0};
    _Static_assert(sizeof cursor <= LOCALAPI_STEP_CURSOR_MAX, "web exit node cursor fits");
    localapi_web_reply_steps(c, &steps, &cursor, sizeof cursor);
}

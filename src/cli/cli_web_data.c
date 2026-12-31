/* Project LocalAPI status, preferences and profiles into the web login client's node data.
 * After Tailscale v1.104.7 client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_prefs.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "cli/cli_web.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/web_ui.h"
#include <stdlib.h>
#include <string.h>

static void member(struct json_w *w, struct cli_json_view obj, const char *field,
                   const char *fallback)
{
    const struct cli_json_view value = cli_json_present(obj, field);
    json_key(w, field);
    if (value.json)
        json_raw(w, value.json, value.len);
    else
        json_raw(w, fallback, strlen(fallback));
}

static void node_ips(struct json_w *w, struct cli_json_view self)
{
    const struct cli_json_view ips = cli_json_get(self, "TailscaleIPs");
    char ip[NETADDR_SLOTS][NETADDR_TEXT_MAX] = {{0}};
    size_t pos = 0;
    struct cli_json_view v;
    while ((v = cli_json_item(ips, &pos)).json) {
        struct netaddr address;
        char text[NETADDR_TEXT_MAX];
        if (json_value_string(v.json, v.len, text, sizeof text) || netaddr_parse(&address, text))
            continue;
        char *out = ip[netaddr_slot(address.family)];
        fmt_copy(out, NETADDR_TEXT_MAX, text);
        if (*ip[NETADDR_V4] && *ip[NETADDR_V6])
            break;
    }
    json_key_str(w, "IPv4", ip[NETADDR_V4]);
    json_key_str(w, "IPv6", ip[NETADDR_V6]);
}

static void node_fields(struct json_w *w, struct cli_json_view status, struct cli_json_view self)
{
    char text[256], id[32];
    member(w, self, "ID", "\"\"");
    const struct cli_json_view backend = cli_json_get(status, "BackendState");
    json_key(w, "Status");
    if (backend.json)
        json_raw(w, backend.json, backend.len);
    else
        json_str(w, "", 0);
    cli_json_text(self, "DNSName", text, sizeof text);
    json_key(w, "DeviceName");
    json_str(w, text, strcspn(text, "."));
    node_ips(w, self);
    member(w, self, "OS", "\"\"");
    cli_json_text(status, "Version", text, sizeof text);
    json_key(w, "IPNVersion");
    json_str(w, text, strcspn(text, "-"));
    fmt(id, sizeof id, "%llu", (unsigned long long)cli_json_u64(self, "UserID"));
    struct cli_json_view profile = cli_json_get(cli_json_get(status, "User"), id);
    json_key(w, "Profile");
    if (profile.json)
        json_raw(w, profile.json, profile.len);
    else
        json_raw(w, LIT("{\"ID\":0,\"LoginName\":\"\",\"DisplayName\":\"\"}"));
    const struct cli_json_view tags = cli_json_get(self, "Tags");
    size_t at = 0;
    json_key_bool(w, "IsTagged", cli_json_item(tags, &at).json != NULL);
    member(w, self, "Tags", "null");
    cli_json_text(self, "KeyExpiry", text, sizeof text);
    char *fraction = strchr(text, '.');
    if (fraction) {
        const char *zone = fraction + 1 + strspn(fraction + 1, "0123456789");
        memmove(fraction, zone, strlen(zone) + 1);
    }
    json_key_str(w, "KeyExpiry", text);
    json_key_bool(w, "KeyExpired", cli_json_true(cli_json_get(self, "Expired")));
    json_key_bool(w, "TUNMode", cli_json_true(cli_json_get(status, "TUN")));
}

static int same_value(struct cli_json_view a, struct cli_json_view b)
{
    return a.json && b.json && a.len == b.len && !memcmp(a.json, b.json, a.len);
}

static int contains(struct cli_json_view list, struct cli_json_view wanted)
{
    size_t pos = 0;
    struct cli_json_view v;
    while ((v = cli_json_item(list, &pos)).json)
        if (same_value(v, wanted))
            return 1;
    return 0;
}

static int default_route(struct cli_json_view value)
{
    return same_value(value, (struct cli_json_view){LIT("\"0.0.0.0/0\"")}) ||
        same_value(value, (struct cli_json_view){LIT("\"::/0\"")});
}

static void routes(struct json_w *w, struct cli_json_view status, struct cli_json_view prefs)
{
    struct cli_json_view allowed = cli_json_get(cli_json_get(status, "Self"), "AllowedIPs");
    struct cli_json_view advertised = cli_json_get(prefs, "AdvertiseRoutes"), v;
    size_t at = 0;
    int exit = 0, approved = 0, array = 0;
    while ((v = cli_json_item(allowed, &at)).json)
        approved |= default_route(v);
    json_key(w, "AdvertisedRoutes");
    at = 0;
    while ((v = cli_json_item(advertised, &at)).json) {
        if (default_route(v)) {
            exit = 1;
            continue;
        }
        if (!array) {
            json_arr(w);
            array = 1;
        }
        json_obj(w);
        json_key(w, "Route");
        json_raw(w, v.json, v.len);
        json_key_bool(w, "Approved", contains(allowed, v));
        json_obj_end(w);
    }
    if (array)
        json_arr_end(w);
    else
        json_null(w);
    json_key_bool(w, "AdvertisingExitNode", exit);
    json_key_bool(w, "AdvertisingExitNodeApproved", approved);
}

static void using_exit_node(struct json_w *w, struct cli_json_view status)
{
    const struct cli_json_view exit = cli_json_present(status, "ExitNodeStatus");
    json_key(w, "UsingExitNode");
    if (!exit.json) {
        json_null(w);
        return;
    }
    const struct cli_json_view id = cli_json_get(exit, "ID");
    size_t at = 0;
    struct cli_json_view peers = cli_json_get(status, "Peer"), peer;
    while ((peer = cli_json_next(peers, &at, NULL, 0)).json)
        if (same_value(id, cli_json_get(peer, "ID")))
            break;
    char name[256];
    cli_json_text(peer, "DNSName", name, sizeof name);
    if (!*name) {
        at = 0;
        struct cli_json_view address = cli_json_item(cli_json_get(exit, "TailscaleIPs"), &at);
        if (!address.json || json_value_string(address.json, address.len, name, sizeof name))
            cli_json_text(exit, "ID", name, sizeof name);
    }
    json_obj(w);
    member(w, exit, "ID", "\"\"");
    json_key_str(w, "Name", name);
    member(w, peer, "Location", "null");
    member(w, exit, "Online", "false");
    json_obj_end(w);
}

static int permits_web(void)
{
    struct lc_response r;
    if (lc_post("/localapi/v0/debug-packet-filter-rules", NULL, 0, 200, &r))
        return 0;
    struct cli_json_view rule, dst;
    size_t i = 0;
    while ((rule = cli_json_item(lc_json(&r), &i)).json) {
        size_t j = 0;
        struct cli_json_view ports = cli_json_get(rule, "DstPorts");
        while ((dst = cli_json_item(ports, &j)).json) {
            struct cli_json_view p = cli_json_get(dst, "Ports");
            if (cli_json_u64(p, "First") <= 5252 && cli_json_u64(p, "Last") >= 5252)
                return 1;
        }
    }
    return 0;
}

static void tailnet(struct json_w *w, const char *name, const char *domain)
{
    char tail[256], display[256];
    struct lc_response r;
    if (!lc_get("/localapi/v0/profiles/current", &r)) {
        const struct cli_json_view profile = cli_json_get(lc_json(&r), "NetworkProfile");
        cli_json_text(profile, "MagicDNSName", tail, sizeof tail);
        cli_json_text(profile, "DisplayName", display, sizeof display);
        if (!*display)
            cli_json_text(profile, "DomainName", display, sizeof display);
        name = tail;
        if (*display)
            domain = display;
    }
    json_key_str(w, "TailnetName", name);
    json_key_str(w, "DomainName", domain);
}

static void data_tail(struct json_w *w, struct cli_json_view prefs,
                      const struct cli_web_server *server)
{
    enum cli_web_distro distro = cli_web_distro();
    json_key_bool(w, "IsSynology",
                  distro == WEB_DISTRO_SYNOLOGY || flag_env_bool("TS_FAKE_SYNOLOGY"));
    json_key_i64(w, "DSMVersion", 0);
    json_key_bool(w, "IsUnraid", distro == WEB_DISTRO_UNRAID);
    const char *token = getenv("UNRAID_CSRF_TOKEN");
    json_key_str(w, "UnraidToken", token ? token : "");
    json_key_str(w, "URLPrefix", strcmp(server->prefix, "/") ? server->prefix : "");
    json_key_bool(w, "RunningSSHServer", cli_json_true(cli_json_get(prefs, "RunSSH")));
    char control[sizeof((struct ipn_prefs *)0)->control_url],
        admin[sizeof control + sizeof "/admin"];
    cli_json_text(prefs, "ControlURL", control, sizeof control);
    fmt(admin, sizeof admin, "%s/admin",
        !*control || cli_login_synonym(control) ? CLI_LOGIN_URL : control);
    json_key_str(w, "ControlAdminURL", admin);
    json_key_str(w, "LicensesURL", "https://tailscale.com/licenses/tailscale");
    web_ui_features_write(w);
    json_key_bool(w, "ACLAllowsAnyIncomingTraffic", permits_web());
    struct lc_response r;
    json_key(w, "ClientVersion");
    if (!lc_get("/localapi/v0/update/check", &r))
        json_raw(w, r.body, r.len);
    else
        json_null(w);
}

void cli_web_data(struct cli_web_request *r)
{
    struct lc_response status, prefs;
    struct json_w pref_buffer;
    cli_json_body_take(&pref_buffer);
    if (lc_get(cli_status_path(CLI_STATUS_WITH_PEERS), &status) ||
        lc_get_into("/localapi/v0/prefs", pref_buffer.buf, pref_buffer.cap, &prefs)) {
        cli_web_error(r, 500, cli_error_text());
        cli_json_body_give();
        return;
    }
    struct json_w w;
    json_w_init(&w, cli_scratch_take(), CLI_SCRATCH_MAX);
    json_obj(&w);
    const struct cli_json_view st = lc_json(&status);
    const struct cli_json_view self = cli_json_get(st, "Self");
    struct cli_json_view current = cli_json_get(st, "CurrentTailnet");
    char name[256], domain[256];
    cli_json_text(current, "MagicDNSSuffix", name, sizeof name);
    cli_json_text(current, "Name", domain, sizeof domain);
    node_fields(&w, st, self);
    using_exit_node(&w, st);
    routes(&w, st, lc_json(&prefs));
    data_tail(&w, lc_json(&prefs), r->server);
    tailnet(&w, name, domain);
    json_obj_end(&w);
    if (w.overflow || w.len >= w.cap)
        cli_web_error(r, 500, "response too large");
    else {
        w.buf[w.len++] = '\n';
        cli_web_reply(r, 200, "application/json", w.buf, w.len);
    }
    cli_scratch_give();
    cli_json_body_give();
}

/* Resolve the web CLI caller and its tailnet grants through LocalAPI.
 * After Tailscale v1.104.7 client/web/auth.go and client/web/web.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_scratch.h"
#include "cli/cli_status.h"
#include "cli/cli_web.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "proto/web_ui.h"
#include <stddef.h>
#include <string.h>

static int whois(const struct netaddr *peer, struct lc_response *r, char *buf, size_t cap)
{
    if (!peer->family)
        return -1;
    char addr[NETADDR_PORT_TEXT_MAX], escaped[3 * sizeof addr];
    char path[sizeof "/localapi/v0/whois?addr=" + sizeof escaped];
    netaddr_format_port(peer, addr, sizeof addr);
    if (url_escape(escaped, sizeof escaped, addr))
        return -1;
    fmt(path, sizeof path, "/localapi/v0/whois?addr=%s", escaped);
    return lc_get_into(path, buf, cap, r);
}

static int tagged(struct cli_json_view node)
{
    size_t cursor = 0;
    return cli_json_item(cli_json_get(node, "Tags"), &cursor).json != NULL;
}

static int same_node(struct cli_json_view node, struct cli_json_view self)
{
    const struct cli_json_view id = cli_json_get(node, "StableID"), own = cli_json_get(self, "ID");
    return id.len == own.len && (!id.len || !memcmp(id.json, own.json, id.len));
}

static void key_text(struct json_w *w, const char *key, struct cli_json_view text)
{
    if (text.len >= 2 && *text.json == '"') {
        json_key(w, key);
        json_raw(w, text.json, text.len);
    } else {
        json_key_str(w, key, "");
    }
}

static void viewer_identity(struct json_w *w, struct cli_json_view node, struct cli_json_view user,
                            unsigned caps)
{
    size_t cursor = 0;
    struct cli_json_view address = cli_json_item(cli_json_get(node, "Addresses"), &cursor);
    char prefix[NETADDR_TEXT_MAX + sizeof "/128"], ip[NETADDR_TEXT_MAX] = "";
    struct netprefix parsed;
    if (address.json && !json_value_string(address.json, address.len, prefix, sizeof prefix) &&
        !prefix_parse(&parsed, prefix)) {
        struct netaddr addr = prefix_addr(&parsed);
        (void)netaddr_format(&addr, ip, sizeof ip);
    }
    json_key(w, "viewerIdentity");
    json_obj(w);
    key_text(w, "loginName", cli_json_get(user, "LoginName"));
    key_text(w, "nodeName", cli_json_get(node, "Name"));
    json_key_str(w, "nodeIP", ip);
    struct cli_json_view picture = cli_json_get(user, "ProfilePicURL");
    if (picture.len > 2 && *picture.json == '"')
        key_text(w, "profilePicUrl", picture);
    web_ui_caps_write(w, caps);
    json_obj_end(w);
}

static void write_auth(struct cli_web_request *r, struct cli_json_view node,
                       struct cli_json_view user, unsigned caps, const char *metric)
{
    cli_web_metric(metric);
    char body[4096];
    struct json_w w;
    json_w_init(&w, body, sizeof body - 1);
    json_obj(&w);
    json_key_str(&w, "serverMode", r->server->readonly ? "readonly" : "login");
    json_key_bool(&w, "authorized", 0);
    if (node.json)
        viewer_identity(&w, node, user, caps);
    json_obj_end(&w);
    if (w.overflow) {
        cli_web_error(r, 500, "response too large");
        return;
    }
    body[w.len++] = '\n';
    cli_web_reply(r, 200, "application/json", body, w.len);
}

static void resolve_auth(struct cli_web_request *r, struct cli_json_view info, const char *session)
{
    struct lc_response response;
    const struct cli_json_view node = cli_json_get(info, "Node");
    const struct cli_json_view user = cli_json_get(info, "UserProfile");
    if (!node.json || !user.json) {
        if (session)
            cli_web_error(r, 401, "not-using-tailscale");
        else
            write_auth(r, node, user, 0, "web_client_viewing_local");
        return;
    }
    if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &response)) {
        cli_web_error(r, session ? 401 : 500, cli_error_text());
        return;
    }
    const struct cli_json_view self = cli_json_present(lc_json(&response), "Self");
    if (!self.json) {
        cli_web_error(r, session ? 401 : 500, "missing self node in tailscale status");
        return;
    }
    const int local = same_node(node, self);
    const int src_tagged = tagged(node), self_tagged = tagged(self);
    const int owner = cli_json_u64(user, "ID") == cli_json_u64(self, "UserID");
    const char *metric = local ? "web_client_viewing_local" : "web_client_viewing_remote";
    const char *denied = NULL;
    unsigned caps = 0;
    if (src_tagged) {
        denied = local ? "tagged-local-source" : "tagged-remote-source";
        metric = local ? "web_client_viewing_local_tag" : "web_client_viewing_remote_tag";
    } else if (!self_tagged && !owner) {
        denied = "not-owner";
        metric = "web_client_viewing_not_owner";
    } else if (!self_tagged) {
        caps = WEB_CAP_ALL;
    } else if (!session) {
        const struct cli_json_view grants =
            cli_json_present(cli_json_get(info, "CapMap"), WEB_UI_CAP);
        if (grants.json && web_ui_caps_parse(grants.json, grants.len, &caps)) {
            cli_web_error(r, 500, "no-browser-session");
            return;
        }
    }
    if (!session)
        write_auth(r, node, user, caps, metric);
    else if (denied || !strcmp(session, "/api/auth/session/wait"))
        cli_web_error(r, 401, denied ? denied : "no-browser-session");
    else
        cli_web_error(r, 503, "browser sessions are unavailable on this listener");
}

void cli_web_auth(struct cli_web_request *r, const char *session)
{
    char *buf = cli_scratch_take();
    struct lc_response response;
    struct cli_json_view info = {0};
    if (!whois(&r->peer, &response, buf, CLI_SCRATCH_MAX))
        info = lc_json(&response);
    cli_clear_error();
    resolve_auth(r, info, session);
    cli_scratch_give();
}

/* tailscale whois and shared identity display, after cmd/tailscale/cli/whois.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_whois.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/url.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "proto/json_value.h"
#include <string.h>

static void row(const char *label, const char *value, int width)
{
    fd_printf_stdout("%s%*s%s\n", label, width - (int)strlen(label), "", value);
}
static void array_text(struct cli_json_view object, const char *key, unsigned skip,
                       const char *separator)
{
    struct cli_json_view list = cli_json_get(object, key), item;
    size_t cursor = 0;
    unsigned index = 0;
    while ((item = cli_json_item(list, &cursor)).json) {
        char text[256];
        if (index++ < skip)
            continue;
        if (index > skip + 1)
            cli_out(separator, strlen(separator));
        if (!json_value_string(item.json, item.len, text, sizeof text))
            cli_out(text, strlen(text));
    }
}
static void print_caps(struct cli_json_view caps)
{
    struct cli_json_view value;
    size_t cursor = 0;
    char key[512];
    if (!caps.json || *caps.json != '{' || caps.len <= 2)
        return;
    cli_out(LIT("Capabilities:\n"));
    while ((value = cli_json_next(caps, &cursor, key, sizeof key)).json) {
        if (value.len == 2 || *value.json == 'n') {
            fd_printf_stdout("  - %s\n", key);
            continue;
        }
        fd_printf_stdout("  - %s:\n      ", key);
        if (!cli_out_indented(value.json, value.len, "      "))
            cli_out(LIT("\n"));
    }
}
/* The tailnet's display name from the node's tailnet-display-name capability, else name. */
static void tailnet_name(struct cli_json_view node, struct cli_json_view tailnet, char *text,
                         size_t cap)
{
    cli_json_text(tailnet, "Name", text, cap);
    struct cli_json_view values =
        cli_json_get(cli_json_get(node, "CapMap"), "tailnet-display-name");
    size_t first = 0;
    struct cli_json_view value = cli_json_item(values, &first);
    char display[512];
    if (value.json && !json_value_string(value.json, value.len, display, sizeof display) &&
        *display)
        fmt_copy(text, cap, display);
}
static void print_tailnet(struct cli_json_view node, const char *tailnet_json)
{
    struct cli_json_view tailnet = {tailnet_json, strlen(tailnet_json)};
    int width = 23;
    char text[512];
    cli_out(LIT("Tailnet:\n"));
    tailnet_name(node, tailnet, text, sizeof text);
    row("  Name:", text, width);
    cli_json_text(tailnet, "StableID", text, sizeof text);
    if (*text)
        row("  ID:", text, width);
    cli_json_text(tailnet, "MagicDNSSuffix", text, sizeof text);
    row("  MagicDNS Suffix:", text, width);
}
static int print_identity(const struct lc_response *r, const char *tailnet)
{
    struct cli_json_view body = {r->body, r->len};
    struct cli_json_view node = cli_json_get(body, "Node");
    struct cli_json_view user = cli_json_get(body, "UserProfile");
    if (!node.json || !user.json)
        return cli_fail("invalid JSON from /localapi/v0/whois");
    struct cli_json_view allowed = cli_json_get(node, "AllowedIPs");
    size_t cursor = 0;
    unsigned count = 0;
    while (cli_json_item(allowed, &cursor).json)
        count++;
    int width = count > 2 ? 18 : 17;
    char text[512];
    cli_out(LIT("Machine:\n"));
    cli_json_text(node, "Name", text, sizeof text);
    size_t tn = strlen(text);
    if (tn && text[tn - 1] == '.')
        text[tn - 1] = 0;
    row("  Name:", text, width);
    cli_json_text(node, "StableID", text, sizeof text);
    row("  ID:", text, width);
    fd_printf_stdout("  Addresses:%*s[", width - 12, "");
    array_text(node, "Addresses", 0, " ");
    cli_out(LIT("]\n"));
    if (count > 2) {
        fd_printf_stdout("  AllowedIPs:%*s[", width - 13, "");
        array_text(node, "AllowedIPs", 2, " ");
        cli_out(LIT("]\n"));
    }
    struct cli_json_view tags = cli_json_get(node, "Tags");
    if (tags.json && tags.len > 2) {
        fd_printf_stdout("  Tags:%*s", width - 7, "");
        array_text(node, "Tags", 0, ", ");
        cli_out(LIT("\n"));
    } else {
        cli_out(LIT("User:\n"));
        cli_json_text(user, "LoginName", text, sizeof text);
        row("  Name:", text, 12);
        struct cli_json_view id = cli_json_get(user, "ID");
        fmt(text, sizeof text, "%.*s", (int)id.len, id.json ? id.json : "");
        row("  ID:", text, 12);
    }
    if (tailnet)
        print_tailnet(node, tailnet);
    print_caps(cli_json_get(body, "CapMap"));
    return 0;
}
int cli_whois_show(const char *addr, const char *proto, enum cli_whois_format format,
                   const char *tailnet)
{
    char a[1024], p[512], path[1600];
    if (url_escape(a, sizeof a, addr) || url_escape(p, sizeof p, proto))
        return cli_fail("identity query too long");
    fmt(path, sizeof path, "/localapi/v0/whois?proto=%s&addr=%s", p, a);
    struct lc_response r = {0};
    if (lc_get(path, &r))
        return r.status == 404 ? cli_fail("peer not found") : 1;
    if (format == CLI_WHOIS_TEXT)
        return print_identity(&r, tailnet);
    if (tailnet) {
        /* whoami adds CurrentTailnet as the last member, over the closing brace. */
        char *end = strrchr(r.body, '}');
        size_t at = end ? (size_t)(end - r.body) : 0, room = CLI_RESPONSE_MAX - at;
        size_t n = end ? fmt(end, room, ",\"CurrentTailnet\":%s}", tailnet) : room;
        if (n >= room)
            return cli_fail("identity response too large");
        r.len = at + n;
    }
    if (cli_out_indented(r.body, r.len, ""))
        return cli_fail("identity response too large");
    cli_out(LIT("\n"));
    return 0;
}
int cli_whois(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail(!argc ? "missing argument, expected one peer"
                              : "too many arguments, expected at most one peer");
    return cli_whois_show(argv[0], cli_flag_str("proto", ""),
                          cli_flag_bool("json", 0) ? CLI_WHOIS_JSON : CLI_WHOIS_TEXT, NULL);
}

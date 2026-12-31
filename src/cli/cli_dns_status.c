/* Render DNS status text with the pinned command's spacing and section order.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_dns.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "proto/json_value.h"
#include <string.h>

static void out(const char *s)
{
    cli_out(s, strlen(s));
}
static void cli_dns_list(struct cli_json_view list, const char *empty)
{
    size_t cursor = 0;
    struct cli_json_view p;
    int count = 0;
    while ((p = cli_json_item(list, &cursor)).json) {
        char text[2048];
        if (!json_value_string(p.json, p.len, text, sizeof text)) {
            fd_printf_stdout("  - %s\n", text);
            count++;
        }
    }
    if (!count)
        out(empty);
}
void cli_dns_resolver_text(struct cli_json_view resolver, enum cli_dns_detail detail)
{
    char addr[2048];
    cli_json_text(resolver, "Addr", addr, sizeof addr);
    out(addr);
    struct cli_json_view bootstrap = cli_json_get(resolver, "BootstrapResolution");
    if (bootstrap.json && *bootstrap.json == '[' &&
        (detail != CLI_DNS_QUERY || bootstrap.len > 2)) {
        out(" (bootstrap: [");
        size_t cursor = 0;
        struct cli_json_view p;
        int first = 1;
        while ((p = cli_json_item(bootstrap, &cursor)).json) {
            char text[64];
            if (!json_value_string(p.json, p.len, text, sizeof text)) {
                if (!first)
                    out(" ");
                out(text);
                first = 0;
            }
        }
        out("])");
    }
}
/* How a resolver list marks its entries: the reference dashes Resolvers and numbers
 * FallbackResolvers from 0. */
enum resolver_mark {
    RESOLVER_DASHED,
    RESOLVER_NUMBERED
};
static void resolver_list(struct cli_json_view list, const char *empty, enum resolver_mark mark)
{
    size_t cursor = 0;
    struct cli_json_view p;
    unsigned count = 0;
    while ((p = cli_json_item(list, &cursor)).json) {
        if (mark == RESOLVER_DASHED)
            out("  - ");
        else
            fd_printf_stdout("  %u: ", count);
        cli_dns_resolver_text(p, CLI_DNS_BASIC);
        out("\n");
        count++;
    }
    if (!count)
        out(empty);
}
static void split_routes(struct cli_json_view list)
{
    size_t cursor = 0;
    struct cli_json_view p, r;
    unsigned count = 0;
    char key[256];
    while ((p = cli_json_next(list, &cursor, key, sizeof key)).json) {
        size_t c = 0;
        while ((r = cli_json_item(p, &c)).json) {
            fd_printf_stdout("  - %-30s -> ", key);
            cli_dns_resolver_text(r, CLI_DNS_BASIC);
            out("\n");
            count++;
        }
    }
    if (!count)
        out("  (no routes configured: split DNS disabled)\n");
}
static void extra_records(struct cli_json_view list)
{
    size_t cursor = 0;
    struct cli_json_view p;
    unsigned count = 0;
    while ((p = cli_json_item(list, &cursor)).json) {
        char name[256], type[32], value[2048];
        cli_json_text(p, "Name", name, sizeof name);
        cli_json_text(p, "Type", type, sizeof type);
        cli_json_text(p, "Value", value, sizeof value);
        if (*type)
            fd_printf_stdout("  - [%s] %-50s -> %s\n", type, name, value);
        else
            fd_printf_stdout("  - %-50s -> %s\n", name, value);
        count++;
    }
    if (!count)
        out("  (no extra records are configured)\n");
}
static void system_config(struct cli_json_view data, enum cli_dns_detail detail)
{
    out("=== System DNS configuration ===\n\n"
        "This is the DNS configuration that Tailscale believes your operating system is using.\n"
        "Tailscale may use this configuration if 'Override Local DNS' is disabled in the admin "
        "console,\n"
        "or if no resolvers are provided by the coordination server.\n\n");
    char error[CLI_ERROR_MAX];
    cli_json_text(data, "SystemDNSError", error, sizeof error);
    struct cli_json_view cfg = cli_json_get(data, "SystemDNS");
    if (*error) {
        if (strstr(error, "not supported"))
            out("  (reading the system DNS configuration is not supported on this platform)\n");
        else
            fd_printf_stdout("  (failed to read system DNS configuration: %s)\n", error);
    } else if (!cfg.json)
        out("  (no OS DNS configuration available)\n");
    else {
        out("Nameservers:\n");
        cli_dns_list(cli_json_get(cfg, "Nameservers"),
                     "  (no nameservers found, DNS queries might fail\nunless the coordination "
                     "server is providing a nameserver)\n");
        out("\nSearch domains:\n");
        cli_dns_list(cli_json_get(cfg, "SearchDomains"), "  (no search domains found)\n");
        if (detail == CLI_DNS_ALL) {
            out("\nMatch domains:\n");
            cli_dns_list(cli_json_get(cfg, "MatchDomains"), "  (no match domains found)\n");
        }
    }
    out("\n[this is a preliminary version of this command; the output format may change in the "
        "future]\n");
}
void cli_dns_status_text(struct cli_json_view data, enum cli_dns_detail detail)
{
    struct cli_json_view enabled = cli_json_get(data, "TailscaleDNS");
    out("\n=== 'Use Tailscale DNS' status ===\n\n");
    if (cli_json_true(enabled))
        out("Tailscale DNS: enabled.\n\nTailscale is configured to handle DNS queries on this "
            "device.\nRun 'tailscale set --accept-dns=false' to revert to your system default DNS "
            "resolver.\n");
    else
        out("Tailscale DNS: disabled.\n\n(Run 'tailscale set --accept-dns=true' to start sending "
            "DNS queries to the Tailscale DNS resolver)\n");
    out("\n=== MagicDNS configuration ===\n\nThis is the DNS configuration provided by the "
        "coordination server to this device.\n\n");
    struct cli_json_view tail = cli_json_get(data, "CurrentTailnet");
    if (!tail.json) {
        out("No tailnet information available; make sure you're logged in to a tailnet.\n");
        return;
    }
    enabled = cli_json_get(tail, "MagicDNSEnabled");
    if (cli_json_true(enabled)) {
        char suffix[256], name[256];
        cli_json_text(tail, "MagicDNSSuffix", suffix, sizeof suffix);
        cli_json_text(tail, "SelfDNSName", name, sizeof name);
        fd_printf_stdout(
            "MagicDNS: enabled tailnet-wide (suffix = %s)\n\nOther devices in your tailnet "
            "can reach this device at %s\n",
            suffix, name);
    } else
        out("MagicDNS: disabled tailnet-wide.\n");
    out("\nResolvers (in preference order):\n");
    resolver_list(cli_json_get(data, "Resolvers"),
                  "  (no resolvers configured, system default will be used: see 'System DNS "
                  "configuration' below)\n",
                  RESOLVER_DASHED);
    out("\nSplit DNS Routes:\n");
    split_routes(cli_json_get(data, "SplitDNSRoutes"));
    out("\n");
    if (detail == CLI_DNS_ALL) {
        out("Fallback Resolvers:\n");
        resolver_list(cli_json_get(data, "FallbackResolvers"),
                      "  (no fallback resolvers configured)\n", RESOLVER_NUMBERED);
        out("\n");
    }
    out("Search Domains:\n");
    cli_dns_list(cli_json_get(data, "SearchDomains"), "  (no search domains configured)\n");
    out("\n");
    if (detail == CLI_DNS_ALL) {
        out("Nameservers IP Addresses:\n");
        cli_dns_list(cli_json_get(data, "Nameservers"), "  (none were provided)\n");
        out("\nCertificate Domains:\n");
        cli_dns_list(cli_json_get(data, "CertDomains"),
                     "  (no certificate domains are configured)\n");
        out("\nAdditional DNS Records:\n");
        extra_records(cli_json_get(data, "ExtraRecords"));
        out("\nFiltered suffixes when forwarding DNS queries as an exit node:\n");
        cli_dns_list(cli_json_get(data, "ExitNodeFilteredSet"), "  (no suffixes are filtered)\n");
        out("\n");
    }
    system_config(data, detail);
}

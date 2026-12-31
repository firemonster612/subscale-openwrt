/* Print the confirmation after a serve or funnel edit: what is now served, and how to stop it.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "cli/cli_json.h"
#include "cli/cli_out.h"
#include "cli/cli_serve_internal.h"
#include "cli/cli_serve_print.h"
#include "cli/cli_status.h"
#include "proto/json_value.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>

void cli_serve_approval(struct cli_serve *s, struct cli_json_view self)
{
    struct cli_json_view caps = cli_json_get(self, "CapMap");
    struct cli_json_view maps = cli_json_get(caps, "service-host");
    size_t pos = 0;
    struct cli_json_view ips = cli_json_get(cli_json_item(maps, &pos), s->service);
    if (!ips.json || *ips.json != '[')
        return;
    s->vip_approved = true;
    struct cli_json_view at;
    pos = 0;
    while (s->vip_count < CLI_SERVE_VIP_ADDRS && (at = cli_json_item(ips, &pos)).json) {
        char value[NETADDR_TEXT_MAX];
        struct netaddr *addr = &s->vip_ips[s->vip_count];
        if (!json_value_string(at.json, at.len, value, sizeof value) && !netaddr_parse(addr, value))
            s->vip_count++;
    }
}

static void service_ip_lines(const struct cli_serve *s)
{
    for (unsigned i = 0; i < s->vip_count; i++) {
        char value[NETADDR_TEXT_MAX];
        const struct netaddr *addr = &s->vip_ips[i];
        netaddr_format(addr, value, sizeof value);
        fd_printf_stdout(addr->family == AF_INET6 ? "|-- tcp://[%s]:%s\n" : "|-- tcp://%s:%s\n",
                         value, s->port);
    }
}

int cli_serve_message(const struct cli_serve *s)
{
    struct serve_view v = serve_config_view(&s->config);
    if (s->session[0])
        v = serve_config_member(serve_config_member(v, SERVE_FIELD_FOREGROUND), s->session);
    if (s->service[0]) {
        if (s->vip_approved)
            cli_out(LIT("Available within your tailnet:\n\n"));
        else
            fd_printf_stdout(
                "This machine is configured as a service proxy for %s, but approval from an "
                "admin is required. Once approved, it will be available in your Tailnet as:\n\n",
                s->service);
        v = serve_config_member(serve_config_member(v, SERVE_FIELD_SERVICES), s->service);
    } else
        fd_printf_stdout("Available %s:\n\n",
                         s->product == CLI_PRODUCT_FUNNEL ? "on the internet"
                                                          : "within your tailnet");
    char hp[SERVE_KEY_MAX];
    fmt(hp, sizeof hp, "%s:%s", s->host, s->port);
    struct serve_view h = serve_config_member(serve_config_member(v, SERVE_FIELD_WEB), hp);
    if (h.json) {
        int http = cli_serve_is_http(v, s->port);
        char at[CLI_SERVE_ORIGIN_MAX];
        cli_serve_origin(at, s->host, strlen(s->host), s->port,
                         !strcmp(s->port, http ? "80" : "443"));
        struct cli_serve_mounts mounts;
        cli_serve_sort_mounts(&mounts, serve_config_member(h, SERVE_FIELD_HANDLERS));
        for (unsigned i = 0; i < mounts.count; i++) {
            const char *type = cli_serve_describe(
                serve_config_member(mounts.handlers, mounts.keys[i]), mounts.desc);
            fd_printf_stdout("%s://%s%s\n|-- %-5s ", http ? "http" : "https", at, mounts.keys[i],
                             type);
            cli_out(mounts.desc, strlen(mounts.desc));
            cli_out(LIT("\n\n"));
        }
    } else if (s->type == CLI_SERVE_TUN) {
        fd_printf_stdout(
            "IPv4 and IPv6 traffic to %s is being routed to your operating system.\nTo "
            "disable the service in TUN mode, run: tailscale serve --service=%s --tun "
            "off\nTo remove config for the service, run: tailscale serve clear %s\n",
            s->host, s->service, s->service);
        return 0;
    } else {
        h = serve_config_member(serve_config_member(v, SERVE_FIELD_TCP), s->port);
        fd_printf_stdout("|-- tcp://%s", hp);
        if (s->type == CLI_SERVE_TLS || s->proxy_protocol) {
            fd_printf_stdout(" (%s", s->type == CLI_SERVE_TLS ? "TLS terminated" : "");
            if (s->proxy_protocol)
                fd_printf_stdout("%sPROXY protocol v%u", s->type == CLI_SERVE_TLS ? ", " : "",
                                 s->proxy_protocol);
            cli_out(LIT(")"));
        }
        cli_out(LIT("\n"));
        if (s->service[0])
            service_ip_lines(s);
        else {
            const struct cli_status *st = cli_get_status(CLI_STATUS_WITHOUT_PEERS);
            if (!st)
                return 1;
            cli_serve_ip_lines(st, s->port);
        }
        cli_serve_forward_line(h);
        cli_out(LIT("\n"));
    }
    if (!s->bg) {
        fd_printf_stdout("Press Ctrl+C to exit.\n");
        return 0;
    }
    fd_printf_stdout(
        "%s started and running in the background.\nTo disable the proxy, run: tailscale %s ",
        s->product == CLI_PRODUCT_FUNNEL ? "Funnel" : "Serve", cli_serve_product_name(s->product));
    if (s->service[0])
        fd_printf_stdout("--service=%s ", s->service);
    fd_printf_stdout("--%s=%s off\n", cli_serve_type_name(s->type), s->port);
    if (s->service[0])
        fd_printf_stdout("To remove config for the service, run: tailscale serve clear %s\n",
                         s->service);
    return 0;
}

/* Resolve a tailnet auth proxy through LocalAPI and configure kubectl for it. */
/* Ported from Tailscale cmd/tailscale/cli/configure-kube.go and ssh.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_kube.h"
#include "base/dnsmsg.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "cli/cli.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_netip.h"
#include "cli/cli_peer_lookup.h"
#include "cli/cli_scratch.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <string.h>
#include <strings.h>

static size_t without_dot(const char *name)
{
    size_t len = strlen(name);
    return len && name[len - 1] == '.' ? len - 1 : len;
}

static int equal_fold(const char *a, size_t a_len, const char *b, size_t b_len)
{
    return a_len == b_len && !strncasecmp(a, b, a_len);
}

static int record_match(const char *arg, const char *name)
{
    if (dnsmsg_fqdn_error(NULL, 0, arg))
        return 0;
    if (equal_fold(arg, strlen(arg), name, strcspn(name, ".")))
        return 1;
    if (dnsmsg_fqdn_error(NULL, 0, name))
        return 0;
    return dnsmsg_name_equal(arg + (*arg == '.'), name + (*name == '.'));
}

static int find_service(struct cli_json_view dns, const char *arg, const struct netaddr *ip,
                        char name[KUBE_DNS_NAME_CAP], char *value, size_t cap)
{
    struct cli_json_view records = cli_json_get(dns, "ExtraRecords"), record;
    size_t cursor = 0;
    while ((record = cli_json_item(records, &cursor)).json) {
        struct netaddr address;
        cli_json_text(record, "Name", name, KUBE_DNS_NAME_CAP);
        cli_json_text(record, "Value", value, cap);
        if (ip ? !netaddr_parse(&address, value) && netaddr_ip_equal(&address, ip)
               : record_match(arg, name))
            return 1;
    }
    return 0;
}

static int service_reachable(struct cli_json_view peers, const struct netaddr *address)
{
    struct netprefix host = prefix_host(address);
    struct cli_json_view peer;
    size_t cursor = 0;
    while ((peer = cli_json_item(peers, &cursor)).json) {
        size_t i = 0;
        struct cli_json_view allowed = cli_json_get(peer, "AllowedIPs"), v;
        while ((v = cli_json_item(allowed, &i)).json) {
            struct netprefix prefix;
            char text[NETADDR_PREFIX_TEXT_MAX];
            if (!json_value_string(v.json, v.len, text, sizeof text) &&
                !prefix_parse(&prefix, text) && prefix_equal(&host, &prefix))
                return 1;
        }
    }
    return 0;
}

static int resolve_service(struct cli_json_view peers, struct cli_json_view dns, const char *arg,
                           const struct netaddr *ip, char name[KUBE_DNS_NAME_CAP])
{
    char quoted[768], value[KUBE_DNS_NAME_CAP];
    flag_quote(quoted, sizeof quoted, arg);
    if (!find_service(dns, arg, ip, name, value, sizeof value))
        return cli_fail("no peer found for %s", quoted);
    struct netaddr address;
    const char *zone;
    if (netaddr_parse_zone(&address, value, &zone)) {
        char why[CLI_NETIP_ERROR_MAX];
        if (cli_netip_parse_addr(value, why))
            return cli_fail("invalid ExtraRecord IP address");
        flag_quote(quoted, sizeof quoted, value);
        return cli_fail("error parsing ExtraRecord IP address %s: %s", quoted, why);
    }
    return service_reachable(peers, &address)
        ? 0
        : cli_fail("%s is in MagicDNS, but is not currently reachable on any known peer", quoted);
}

static int resolve_proxy(const char *arg, char name[KUBE_DNS_NAME_CAP], char *scratch)
{
    const char status_path[] = "/localapi/v0/status";
    struct lc_response status;
    if (lc_get_into(status_path, scratch, CLI_SCRATCH_MAX, &status))
        return 1;
    char state[32];
    cli_json_text(lc_json(&status), "BackendState", state, sizeof state);
    if (strcmp(state, "Running") != 0)
        return cli_fail("Tailscale is not running");

    struct lc_response dns;
    const struct lc_request req = {
        .method = "GET", .path = "/localapi/v0/dns-config", .deadline = lc_deadline(5000000000LL)};
    enum lc_result rc = lc_send(&req, &dns);
    if (rc == CLI_LC_DEADLINE)
        return cli_fail("Get \"http://local-tailscaled.sock%s\": context deadline exceeded",
                        req.path);
    if (rc || lc_check_status(&dns, 200))
        return 1;
    struct cli_json_view peers = cli_json_get(lc_json(&status), "Peer");
    struct cli_json_view peer;
    CLI_PEER_MATCHES(peer, peers, arg)
    {
        cli_json_text(peer, "DNSName", name, KUBE_DNS_NAME_CAP);
        return 0;
    }
    struct netaddr address;
    const struct netaddr *ip = netaddr_parse(&address, arg) ? NULL : &address;
    return resolve_service(peers, lc_json(&dns), arg, ip, name);
}

int cli_kubeconfig(int argc, char **argv)
{
    if (argc != 1 || !*argv[0])
        return cli_usage(argc, argv);
    const char *scheme = cli_flag_bool("http", 0) ? "http://" : "https://";
    char host[KUBE_URL_HOST_CAP];
    const char *arg = cli_kubeconfig_input(argv[0], host, &scheme);
    if (!arg)
        return 1;

    char name[KUBE_DNS_NAME_CAP];
    int error = resolve_proxy(arg, name, cli_scratch_take());
    cli_scratch_give();
    if (error)
        return error;
    name[without_dot(name)] = 0;
    char server[sizeof name + sizeof "https://"];
    fmt(server, sizeof server, "%s%s", scheme, name);
    if (cli_kubeconfig_write(name, server))
        return 1;
    char quoted[4 * sizeof name], url[4 * sizeof server];
    flag_quote(quoted, sizeof quoted, name);
    flag_quote(url, sizeof url, server);
    fd_printf_stdout("kubeconfig configured for %s at URL %s\n", quoted, url);
    return 0;
}

/* Parse the text values of a services file as tailcfg and conffile do: ProtoPortRange
 * sources, Target destinations, service names, and the text of a port range.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/parse.h"
#include "base/path.h"
#include "cli/cli.h"
#include "cli/cli_serve_file.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>
#include <string.h>

static const struct cli_port_range any_port = {0, 65535};

static int bad_ports(const char *ports, const char *why)
{
    return cli_fail("port range \"%s\": %s", ports, why);
}
/* tailcfg.ParseHostPortRange: text is lowercased and cut to its host in place. */
static int host_port_range(char *text, struct cli_port_range *range)
{
    ascii_lower_in_place(text);
    char *colon = strrchr(text, ':');
    if (!colon)
        return cli_fail("hostport must contain a colon (\":\")");
    *colon = 0;
    const char *ports = colon + 1, *dash = strchr(ports, '-');
    if (strchr(text, ','))
        return cli_fail("host cannot contain a comma (\",\")");
    if (!strcmp(ports, "*")) {
        *range = any_port;
        return 0;
    }
    if (!*ports)
        return cli_fail("invalid port list: \"\"");
    if (dash && strchr(dash + 1, '-'))
        return bad_ports(ports, "too many dashes(-)");
    uint64_t first, last;
    if (parse_u64(ports, dash ? (size_t)(dash - ports) : strlen(ports), 10, &first) ||
        first > 65535)
        return bad_ports(ports, "invalid first integer");
    last = first;
    if (dash && (parse_u64(dash + 1, strlen(dash + 1), 10, &last) || last > 65535))
        return bad_ports(ports, "invalid last integer");
    if (!first)
        return bad_ports(ports, "first port must be >0, or use '*' for wildcard");
    if (first > last)
        return bad_ports(ports, "first port must be >= last port");
    *range = (struct cli_port_range){(uint16_t)first, (uint16_t)last};
    return 0;
}
/* ipproto.Proto's UnmarshalText, reduced to what set-config asks of it: is it TCP. */
static int source_proto(const char *name, uint8_t *out)
{
    static const char other_names[] = " ah dccp egp esp gre icmp icmpv4 icmpv6 igmp igp "
                                      "ip-in-ip ipv4 ipv6-icmp sctp tsmp udp ";
    uint64_t n;
    int number = !parse_u64(name, strlen(name), 10, &n) && n <= 255;
    if (!strcmp(name, "*") || (number && !n))
        *out = CLI_SOURCE_ANY;
    else if (!strcmp(name, "tcp") || (number && n == 6))
        *out = CLI_SOURCE_TCP;
    else
        *out = CLI_SOURCE_OTHER;
    if (*out != CLI_SOURCE_OTHER || number)
        return 0;
    char word[SERVE_KEY_MAX + 4];
    fmt(word, sizeof word, " %s ", name);
    if (strchr(name, ' ') || !strstr(other_names, word))
        return cli_fail("proto name \"%s\" not known; use protocol number 0-255", name);
    return 0;
}
/* tailcfg.ProtoPortRange's UnmarshalText. */
int cli_serve_parse_source(const char *key, struct cli_serve_endpoint *e)
{
    if (!*key)
        return cli_fail("empty string");
    if (!strcmp(key, "*")) {
        e->source = any_port;
        e->source_proto = CLI_SOURCE_ANY;
        return 0;
    }
    char text[SERVE_KEY_MAX + 2];
    fmt(text, sizeof text, "%s%s", strchr(key, ':') ? "" : "*:", key);
    if (host_port_range(text, &e->source))
        return 1;
    return *text ? source_proto(text, &e->source_proto) : cli_fail("empty protocol");
}
static const char *const proto_names[CLI_PROTO_TUN + 1] = {
    [CLI_PROTO_HTTP] = "http",
    [CLI_PROTO_HTTPS] = "https",
    [CLI_PROTO_HTTPS_INSECURE] = "https+insecure",
    [CLI_PROTO_TCP] = "tcp",
    [CLI_PROTO_TLS_TERMINATED_TCP] = "tls-terminated-tcp",
    [CLI_PROTO_FILE] = "file",
};
const char *cli_serve_proto_name(enum cli_serve_proto proto)
{
    return proto_names[proto];
}
/* conffile.Target's UnmarshalJSONFrom, on its decoded string, which it cuts in place. */
int cli_serve_parse_target(char *text, struct cli_serve_endpoint *e)
{
    e->ports = (struct cli_port_range){0, 0};
    e->proto = CLI_PROTO_TUN;
    e->destination = "";
    if (!strcmp(text, "TUN"))
        return 0;
    char *sep = strstr(text, "://");
    if (!sep)
        return cli_fail("handler not of form <proto>://<destination>");
    *sep = 0;
    unsigned proto = 0;
    while (proto < CLI_PROTO_TUN && strcmp(text, proto_names[proto]) != 0)
        proto++;
    if (proto == CLI_PROTO_TUN)
        return cli_fail("unsupported protocol");
    e->proto = (uint8_t)proto;
    e->destination = sep + 3;
    if (proto == CLI_PROTO_FILE) {
        if (*e->destination)
            path_clean(sep + 3);
        else
            e->destination = "."; /* path.Clean("") */
        return 0;
    }
    if (!strncmp(e->destination, LIT("unix:")))
        return e->destination[5] ? 0 : cli_fail("unix socket path cannot be empty");
    return host_port_range(sep + 3, &e->ports);
}

/* tailcfg.PortRange's String. */
void cli_port_range_text(char out[CLI_PORT_RANGE_TEXT], struct cli_port_range r)
{
    if (r.first == r.last)
        fmt(out, CLI_PORT_RANGE_TEXT, "%u", r.first);
    else if (cli_port_range_any(r))
        fmt_copy(out, CLI_PORT_RANGE_TEXT, "*");
    else
        fmt(out, CLI_PORT_RANGE_TEXT, "%u-%u", r.first, r.last);
}

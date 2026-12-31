/* A services configuration file for `serve set-config`, decoded and checked whole before
 * set-config changes anything, as conffile.LoadServicesConfig does. */
#ifndef SUBSCALE_CLI_SERVE_FILE_H
#define SUBSCALE_CLI_SERVE_FILE_H
#include "base/lit.h"
#include "serveconfig/serve_config.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CLI_SERVICES_FILE_VERSION "0.0.1"

/* Each endpoint serves at least one TCP port, and a service holds at most SERVE_TCP_MAX. */
enum {
    CLI_SERVE_ENDPOINTS_MAX = SERVE_TCP_MAX,
    CLI_SERVE_FILE_POINTER_MAX = 2 * SERVE_JSON_MAX + 1
};
int cli_serve_file_scan(char *text, size_t len, struct serve_view *root);
/* tailcfg.PortRange: inclusive; "*" is 0-65535. */
struct cli_port_range {
    uint16_t first, last;
};
static inline int cli_port_range_any(struct cli_port_range r)
{
    return r.first == 0 && r.last == 65535;
}
/* Its text, as "80", "80-81" or "*". */
enum {
    CLI_PORT_RANGE_TEXT = sizeof "65535-65535"
};
void cli_port_range_text(char out[CLI_PORT_RANGE_TEXT], struct cli_port_range r);
/* The IP protocol of an endpoint's source: none named ("*" or a bare port), TCP, or another. */
enum cli_serve_source {
    CLI_SOURCE_ANY,
    CLI_SOURCE_TCP,
    CLI_SOURCE_OTHER
};
/* conffile.ServiceProtocol. */
enum cli_serve_proto {
    CLI_PROTO_HTTP,
    CLI_PROTO_HTTPS,
    CLI_PROTO_HTTPS_INSECURE,
    CLI_PROTO_TCP,
    CLI_PROTO_TLS_TERMINATED_TCP,
    CLI_PROTO_FILE,
    CLI_PROTO_TUN
};
/* One "source": "target" endpoint. destination is a lowercased host for a port target, the
 * cleaned path of a file target (path.Clean), the "unix:" socket of any other, and "" for TUN; ports is zero for
 * the last three. */
struct cli_serve_endpoint {
    struct cli_port_range source, ports;
    uint8_t source_proto, proto; /* enum cli_serve_source, enum cli_serve_proto */
    const char *destination;
};
/* The scheme a target names, as "http"; NULL for TUN. */
const char *cli_serve_proto_name(enum cli_serve_proto proto);
/* Each fails with the reference's message. A source is tailcfg.ProtoPortRange text; a target
 * is the decoded conffile.Target string, cut in place to e's destination; a name is a
 * tailcfg.ServiceName. */
int cli_serve_parse_source(const char *key, struct cli_serve_endpoint *e);
int cli_serve_parse_target(char *text, struct cli_serve_endpoint *e);
/* A "unix:" socket target, which has no ports; a file target is a path, not a socket. */
static inline int cli_serve_unix_socket(const struct cli_serve_endpoint *e)
{
    return e->proto != CLI_PROTO_FILE && !strncmp(e->destination, LIT("unix:"));
}
struct cli_serve_details {
    const char *name;
    unsigned count;
    uint8_t advertised; /* "advertised" was absent, null or true */
    uint8_t has_endpoints, versioned;
    struct cli_serve_endpoint endpoints[CLI_SERVE_ENDPOINTS_MAX];
};
/* A legacy file is a raw ServeConfig in config; its services are listed by name, always
 * advertised, without endpoints. strings holds every name and destination: each decoded
 * string is shorter than the JSON string it came from, so the file's bound covers them, and
 * the --service name is under SERVE_KEY_MAX. */
struct cli_services_file {
    int legacy;
    struct serve_config config;
    unsigned count;
    struct cli_serve_details services[SERVE_SERVICES_MAX];
    size_t used;
    char strings[SERVE_JSON_MAX + SERVE_KEY_MAX];
};
/* Decode a whole file, read as HuJSON unless that is omitted; its comments and trailing
 * commas become spaces in text. service is the --service name, or "" for --all. Fails with
 * the reference's message for the first problem, as conffile.LoadServicesConfig reports it
 * (without its "could not read config from file" prefix). */
int cli_services_file_decode(struct cli_services_file *f, char *text, size_t len,
                             const char *service);
#endif

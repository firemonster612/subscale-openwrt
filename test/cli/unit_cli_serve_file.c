/* Services configuration files decoded whole, as conffile.LoadServicesConfig decodes them. Each
 * expected error is the reference's, printed by its LoadServicesConfig for the same file. */
#include "../support/check.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_serve_file.h"
#include <string.h>

static struct cli_services_file f;

static int decode(const char *service, const char *text)
{
    static char copy[SERVE_JSON_MAX];
    fmt_copy(copy, sizeof copy, text);
    return cli_services_file_decode(&f, copy, strlen(copy), service);
}
static void fails(const char *service, const char *text, const char *want)
{
    CHECK(decode(service, text) == 1);
    CHECK_STR(cli_error_text(), want);
}
#define ONE "svc:example"
#define V "{\"version\":\"0.0.1\","
#define ALL(services) V "\"services\":{" services "}}"

/* The members a user can get wrong: a type, a typo, a missing field. */
static void wrong_members(void)
{
    static const char *const kinds[][2] = {
        {"5", "number"}, {"\"x\"", "string"}, {"true", "boolean"}, {"[]", "array"}};
    for (unsigned i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        char text[128], want[256];
        strcpy(text, V "\"endpoints\":");
        strcat(strcat(text, kinds[i][0]), "}");
        strcpy(want, "json: cannot unmarshal JSON ");
        strcat(strcat(want, kinds[i][1]),
               " into Go map[*tailcfg.ProtoPortRange]*conffile.Target "
               "within \"/endpoints\"");
        fails(ONE, text, want);
    }
    fails(ONE, V "\"endpoints\":null}", "service \"svc:example\": missing \"endpoints\" field");
    fails(ONE, "{\"version\":\"0.0.1\"}", "service \"svc:example\": missing \"endpoints\" field");
    fails("", ALL("\"svc:a\":{\"endpoints\":5}"),
          "json: cannot unmarshal JSON number into Go map[*tailcfg.ProtoPortRange]*conffile.Target "
          "within \"/services/svc:a/endpoints\"");
    fails("", ALL("\"svc:a\":{}"), "service \"svc:a\": missing \"endpoints\" field");
    fails("", ALL("\"svc:a\":{},\"svc:b\":42"),
          "json: cannot unmarshal JSON number into Go conffile.ServiceDetailsFile within "
          "\"/services/svc:b\"");
    fails("", ALL("\"svc:a\":[]"),
          "json: cannot unmarshal JSON array into Go conffile.ServiceDetailsFile within "
          "\"/services/svc:a\"");
    fails("", V "\"services\":5}",
          "json: cannot unmarshal JSON number into Go "
          "map[tailcfg.ServiceName]*conffile.ServiceDetailsFile within \"/services\"");
    fails(ONE, V "\"endpoints\":{\"tcp:80\":5}}",
          "json: cannot unmarshal JSON number into Go string within \"/endpoints/tcp:80\"");
    fails(ONE, V "\"endpoints\":{},\"advertised\":\"yes\"}",
          "json: cannot unmarshal JSON string into Go opt.Bool within \"/advertised\": invalid "
          "opt.Bool value \"\\\"yes\\\"\"");
    fails(ONE, V "\"endpoints\":{},\"advertised\":1}",
          "json: cannot unmarshal JSON number into Go opt.Bool within \"/advertised\": invalid "
          "opt.Bool value \"1\"");
    fails(ONE, V "\"endpoints\":{},\"advertised\":{\"a\": 1}}",
          "json: cannot unmarshal JSON object into Go opt.Bool within \"/advertised\": invalid "
          "opt.Bool value \"{\\\"a\\\": 1}\"");
    fails(ONE, V "\"endpoints\":{},\"Endpoints\":{}}",
          "json: cannot unmarshal JSON string into Go conffile.ServiceDetailsFile: unknown object "
          "member name \"Endpoints\"");
    fails("", V "\"foo\":1,\"services\":{}}",
          "json: cannot unmarshal JSON string into Go conffile.ServicesConfigFile: unknown object "
          "member name \"foo\"");
    fails("", ALL("\"svc:a\":{\"endpoints\":{},\"foo\":1}"),
          "json: cannot unmarshal JSON string into Go conffile.ServiceDetailsFile: unknown object "
          "member name \"foo\" within \"/services/svc:a\"");
    fails("", ALL("\"svc:a\":{\"version\":\"0.0.1\",\"endpoints\":{}}"),
          "services cannot be versioned separately from config file");
    fails("", ALL("\"svc:a\":{\"version\":5,\"endpoints\":{}}"),
          "json: cannot unmarshal JSON number into Go string within \"/services/svc:a/version\"");
    fails(ONE, "{\"version\":1}",
          "could not parse config file version: json: cannot unmarshal JSON number into Go "
          "string within \"/version\"");
    fails(ONE, "{\"version\":\"0.0.2\"}", "unsupported config file version \"0.0.2\"");
    char version[1025 + 1], text[1100], want[1100];
    memset(version, '9', sizeof version - 1);
    version[sizeof version - 1] = 0;
    fmt(text, sizeof text, "{\"version\":\"%s\"}", version);
    fmt(want, sizeof want, "unsupported config file version \"%s\"", version);
    fails(ONE, text, want);
    fails("", ALL("\"a\":{\"endpoints\":{}}"),
          "\"a\" is not a valid service name: must start with 'svc:'");
    fails("", ALL("\"svc:-a\":{\"endpoints\":{}}"),
          "\"-a\" is not a valid DNS label: must start with a letter or number");
    fails("", ALL("\"svc:a_b\":{\"endpoints\":{}}"),
          "\"a_b\" is not a valid DNS label: contains invalid character '_'");
    fails("", ALL("\"svc:\":{\"endpoints\":{}}"),
          "\"svc:\" is not a valid service name: must not be empty after the 'svc:' prefix");
    fails("", ALL("\"svc:a-\":{\"endpoints\":{}}"),
          "\"a-\" is not a valid DNS label: must end with a letter or number");
    fails("",
          ALL("\"svc:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\":{"
              "\"endpoints\":{}}"),
          "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" is too long, max "
          "length is 63 bytes");
    fails(ONE, "{\"endpoints\":{}}",
          "config file looks like a Services configuration file but is missing the required "
          "\"version\" field");
}

static void endpoint(const char *source, const char *target, const char *want)
{
    char text[256];
    strcpy(text, V "\"endpoints\":{\"");
    strcat(strcat(strcat(strcat(text, source), "\":\""), target), "\"}}");
    fails(ONE, text, want);
}
static void wrong_endpoints(void)
{
    endpoint("tcp:abc", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:abc\": port range \"abc\": invalid first integer");
    endpoint("tcp:0", "http://localhost:0",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:0\": port range \"0\": first port must be >0, or use '*' for "
             "wildcard");
    endpoint("tcp:90-80", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:90-80\": port range \"90-80\": first port must be >= last port");
    endpoint("tcp:70000", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:70000\": port range \"70000\": invalid first integer");
    endpoint("tpc:80", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tpc:80\": proto name \"tpc\" not known; use protocol number 0-255");
    endpoint("tcp:80", "localhost:80",
             "json: cannot unmarshal into Go conffile.Target within \"/endpoints/tcp:80\": "
             "handler not of form <proto>://<destination>");
    endpoint("tcp:80", "ftp://localhost:80",
             "json: cannot unmarshal into Go conffile.Target within \"/endpoints/tcp:80\": "
             "unsupported protocol");
    endpoint("tcp:80", "http://localhost",
             "json: cannot unmarshal into Go conffile.Target within \"/endpoints/tcp:80\": "
             "hostport must contain a colon (\":\")");
    endpoint("tcp:80", "http://unix:",
             "json: cannot unmarshal into Go conffile.Target within \"/endpoints/tcp:80\": unix "
             "socket path cannot be empty");
    endpoint("tcp:80", "http://localhost:80-81",
             "service \"svc:example\": source and destination port ranges must be of equal size");
    endpoint("*", "http://localhost:80",
             "service \"svc:example\": source and destination port ranges must be of equal size");
    endpoint(":80", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/:80\": empty protocol");
    endpoint("", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/\": empty string");
    endpoint("tcp:", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:\": invalid port list: \"\"");
    endpoint("tcp:1-2-3", "http://localhost:80",
             "json: cannot unmarshal JSON string into Go tailcfg.ProtoPortRange within "
             "\"/endpoints/tcp:1-2-3\": port range \"1-2-3\": too many dashes(-)");
    endpoint("tcp:80", "http://a,b:80",
             "json: cannot unmarshal into Go conffile.Target within \"/endpoints/tcp:80\": host "
             "cannot contain a comma (\",\")");
    endpoint("tcp:80", "TUN",
             "service \"svc:example\": destination \"TUN\" can only be used with source \"*\"");
    endpoint("tcp:2000-2128", "tcp://127.0.0.1:9000-9128",
             "service \"svc:example\": more than 128 TCP ports");
    fails(ONE, V "\"endpoints\":{\"*\":\"TUN\",\"tcp:80\":\"http://localhost:80\"}}",
          "service \"svc:example\": cannot mix TUN mode with non-TUN mode");
    fails(ONE,
          V "\"endpoints\":{\"tcp:80\":\"http://localhost:80\",\"tcp:80-81\":\"http://"
            "localhost:80-81\"}}",
          "service \"svc:example\": source port ranges \"80\" and \"80-81\" overlap");
}

static void decoded(void)
{
    CHECK(!decode(
        ONE,
        V "\"endpoints\":{\"TCP:3001-3002\":\"tcp://LocalHost:4001-4002\","
          "\"udp:53\":\"http://unix:/run/a.sock\",\"tcp:80\":\"file:///srv//site/../www/\"},"
          "\"advertised\":null}"));
    CHECK(!f.legacy && f.count == 1 && !strcmp(f.services[0].name, ONE));
    const struct cli_serve_details *svc = &f.services[0];
    CHECK(svc->advertised && svc->count == 3);
    const struct cli_serve_endpoint *e = svc->endpoints;
    CHECK(e[0].source_proto == CLI_SOURCE_TCP && e[0].source.first == 3001 &&
          e[0].source.last == 3002 && e[0].proto == CLI_PROTO_TCP);
    CHECK(!strcmp(e[0].destination, "localhost") && e[0].ports.first == 4001 &&
          e[0].ports.last == 4002 && !cli_serve_unix_socket(&e[0]));
    CHECK(e[1].source_proto == CLI_SOURCE_OTHER && e[1].proto == CLI_PROTO_HTTP);
    CHECK(!strcmp(e[1].destination, "unix:/run/a.sock") && cli_serve_unix_socket(&e[1]));
    CHECK(e[2].proto == CLI_PROTO_FILE && !strcmp(e[2].destination, "/srv/www"));

    CHECK(!decode("",
                  ALL("\"svc:a\":{\"endpoints\":{\"*\":\"TUN\"},\"advertised\":false},"
                      "\"svc:b\":{\"endpoints\":{}}")));
    CHECK(f.count == 2 && !f.services[0].advertised && f.services[1].advertised);
    CHECK(f.services[0].endpoints[0].proto == CLI_PROTO_TUN && !f.services[1].count);
    CHECK(!decode("", V "\"services\":null}") && !f.count);
}

/* HuJSON, as conffile.LoadServicesConfig standardizes it before decoding. */
static void hujson(void)
{
    CHECK(!decode("", "{\"version\":\"0.0.1\", /* example */ \"services\":{}}") && !f.count);
    CHECK(!decode(ONE, "// web\n" V "\"endpoints\":{\"tcp:80\":\"http://localhost:80\",},}"));
    CHECK(f.count == 1 && f.services[0].count == 1);
    CHECK(!decode("", "{\"Services\":{\"svc:a\":{},},}") && f.legacy && f.count == 1);
    fails("", V "/* open", "hujson: line 1, column 20: parsing comment: unexpected EOF");
}

static void legacy(void)
{
    CHECK(!decode("",
                  "{\"TCP\":{\"80\":{\"HTTP\":true}},\"Services\":{\"svc:b\":{},"
                  "\"svc:a\":{\"Tun\":true}}}"));
    CHECK(f.legacy && f.count == 2 && f.services[0].advertised && !f.services[0].count);
    CHECK(!strcmp(f.services[0].name, "svc:a") && !strcmp(f.services[1].name, "svc:b"));
    fails("", "{\"TCP\":5}",
          "could not parse serve config: json: cannot unmarshal JSON number into Go "
          "map[uint16]*ipn.TCPPortHandler within \"/TCP\"");
}

int main(void)
{
    wrong_members();
    wrong_endpoints();
    decoded();
    hujson();
    legacy();
    return 0;
}

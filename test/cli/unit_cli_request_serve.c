/* The LocalAPI requests sent by Serve commands. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"

/* set-config must reject the whole file before any LocalAPI request can read or change the
 * existing services: the reference decodes it first. */
static void rejected_before_daemon(const char *flag, const char *text, const char *why)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "rq-serve-invalid");
    char path[128];
    CHECK(fmt(path, sizeof path, "%s/services.json", api.dir) < sizeof path);
    write_file(path, text);

    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "serve", "set-config", (char *)flag, path};
    cli_child_start(&cli, 6, argv, CLI_STDERR);
    struct pollfd fds[] = {{cli.output, POLLIN, 0}, {api.server, POLLIN, 0}};
    CHECK(poll(fds, 2, 2000) == 1 && fds[0].revents && !fds[1].revents);

    char out[512], expected[512];
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    CHECK(fmt(expected, sizeof expected, "could not read config from file \"%s\": %s\n", path,
              why) < sizeof expected);
    CHECK_STR(out, expected);
    fake_localapi_close(&api);
}
static void invalid_services_files(void)
{
    rejected_before_daemon("--all", "{\"version\":\"0.0.1\",\"services\":5}",
                           "json: cannot unmarshal JSON number into Go "
                           "map[tailcfg.ServiceName]*conffile.ServiceDetailsFile within "
                           "\"/services\"");
    /* A wrong-typed endpoints once read as no endpoints, deleting the service. */
    rejected_before_daemon("--service=svc:web", "{\"version\":\"0.0.1\",\"endpoints\":5}",
                           "json: cannot unmarshal JSON number into Go "
                           "map[*tailcfg.ProtoPortRange]*conffile.Target within \"/endpoints\"");
    rejected_before_daemon(
        "--all", "{\"version\":\"0.0.1\",\"services\":{\"svc:web\":{\"endpoints\":null}}}",
        "service \"svc:web\": missing \"endpoints\" field");
}

/* A service file replaces the service's config, lowercasing its host and bracketing an IPv6
 * one as the reference does, and advertises the service. */
static void applies_service_file(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "rq-serve-apply");
    char path[128], out[512];
    CHECK(fmt(path, sizeof path, "%s/services.json", api.dir) < sizeof path);
    write_file(path,
               "{\"version\":\"0.0.1\",\"endpoints\":{\"tcp:443\":\"https://LocalHost:3000\","
               "\"tcp:8443\":\"http://::1:8080\"}}");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "serve", "set-config", "--service=svc:web", path};
    cli_child_start(&cli, 6, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/status?peers=false ", "200 OK",
                        "{\"BackendState\":\"Running\",\"MagicDNSSuffix\":\"tail.test\"}");
    fake_localapi_reply(&api, "GET /localapi/v0/serve-config ", "200 OK",
                        "{\"Services\":{\"svc:web\":{\"Tun\":true}}}");
    fake_localapi_reply(&api, "GET /localapi/v0/prefs ", "200 OK",
                        "{\"AdvertiseServices\":[\"svc:db\"]}");
    fake_localapi_reply(&api, "PATCH /localapi/v0/prefs ", "200 OK", "{}");
    CHECK_STR(api.body,
              "{\"AdvertiseServicesSet\":true,\"AdvertiseServices\":[\"svc:db\","
              "\"svc:web\"]}");
    fake_localapi_reply(&api, "POST /localapi/v0/serve-config ", "200 OK", "");
    CHECK_STR(api.body,
              "{\"Services\":{\"svc:web\":{\"TCP\":{\"443\":{\"HTTPS\":true},\"8443\":{\"HTTP\":"
              "true}},\"Web\":{\"web.tail.test:443\":{\"Handlers\":{\"/\":{\"Proxy\":"
              "\"https://localhost:3000\"}}},\"web.tail.test:8443\":{\"Handlers\":{\"/\":{"
              "\"Proxy\":\"http://[::1]:8080\"}}}}}}}");
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0 && !*out);
    fake_localapi_close(&api);
}

static void missing_services_file(void)
{
    char dir[64], file[64], out[512], expected[512];
    scratch_unused_file(dir, file, sizeof dir, "rq-serve-missing");
    char *argv[] = {"tailscale", "serve", "set-config", "--all", file};
    struct cli_child cli;
    cli_child_start(&cli, 5, argv, CLI_STDERR);
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    fmt(expected, sizeof expected,
        "could not read config from file \"%s\": open %s: no such file or directory\n", file, file);
    CHECK_STR(out, expected);
    scratch_remove(dir);
}

int main(void)
{
    cli_request_run(
        "rq-serve-reset", CLI_REQUEST_ARGS("serve", "reset"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(
            "POST /localapi/v0/serve-config HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
            "Content-Length: 2\r\n\r\n",
            CLI_REQUEST_REPLY("200 OK", 0))),
        0, "");
    cli_request_run(
        "rq-serve-etag", CLI_REQUEST_ARGS("serve", "clear", "svc:web"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X(
                "GET /localapi/v0/serve-config HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                    CLI_REQUEST_EMPTY,
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"Services\":{\"svc:web\":{}}}"),
            CLI_REQUEST_X("GET /localapi/v0/prefs HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          cli_request_ok_empty),
            CLI_REQUEST_X(
                "POST /localapi/v0/serve-config HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                "If-Match: 25085ddf717e4b1dbe32c4975d68976da78f150e83da6a8a2be9bc9574fb4114\r\n"
                "Content-Length: 2\r\n\r\n",
                CLI_REQUEST_REPLY("200 OK", 0))),
        0, "");
    cli_request_run("rq-serve-busy", CLI_REQUEST_ARGS("serve", "reset"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X("POST /localapi/v0/serve-config ",
                                                  "HTTP/1.1 412 Precondition Failed\r\n"
                                                  "Content-Length: 14\r\n\r\netag mismatch\n")),
                    1,
                    "Another client is changing the serve config; please try again.\n"
                    "sending serve config: Preconditions failed: etag mismatch\n");
    invalid_services_files();
    applies_service_file();
    missing_services_file();
    return 0;
}

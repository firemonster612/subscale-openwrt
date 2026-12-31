/* The request heads the CLI sends to LocalAPI, one command per way the transport builds a
 * request: what the daemon sees must not change when the transport does. */
#define _GNU_SOURCE
#include "cli_request_fixture.h"
#include <stdlib.h>
#include <string.h>

static const char status_running[] =
    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
    "{\"BackendState\":\"Running\",\"TailscaleIPs\":[\"100.64.0.1\"],"
    "\"Self\":{\"ID\":\"n1\",\"HostName\":\"a\",\"DNSName\":\"a.ts.net.\","
    "\"TailscaleIPs\":[\"100.64.0.1\"],\"Online\":true},"
    "\"CurrentTailnet\":{\"MagicDNSSuffix\":\"ts.net\"}}";

static void ordinary_calls(void)
{
    cli_request_run("rq-logout", CLI_REQUEST_ARGS("logout", "--reason=bye"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "POST /localapi/v0/logout HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                        "X-Tailscale-Reason: Ynll\r\n" CLI_REQUEST_EMPTY,
                        cli_request_no_content)),
                    0, "");
    cli_request_run(
        "rq-down", CLI_REQUEST_ARGS("down", "--reason=bye"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                          "X-Tailscale-Reason: Ynll\r\n" CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("PATCH /localapi/v0/prefs HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                          "X-Tailscale-Reason: Ynll\r\n"
                          "Content-Length: 576\r\n\r\n",
                          cli_request_ok_empty)),
        0, "");
    /* No ssh on PATH: the command stops after its two requests. */
    (void)setenv("PATH", "/nonexistent", 1);
    cli_request_run(
        "rq-ssh", CLI_REQUEST_ARGS("ssh", "a"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("GET /localapi/v0/prefs HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          cli_request_ok_empty)),
        1, "no system \'ssh\' command found: exec: \"ssh\": executable file not found in $PATH\n");
}

static void raw_and_deadline_calls(void)
{
    cli_request_run(
        "rq-endpoints", CLI_REQUEST_ARGS("debug", "peer-endpoint-changes", "100.64.0.2"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("GET /localapi/v0/debug-peer-endpoint-changes?ip=100.64.0.2 "
                          "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                          cli_request_ok_empty)),
        0, "{}\n");
    cli_request_run(
        "rq-dial-types", CLI_REQUEST_ARGS("debug", "dial-types", "100.64.0.2", "80"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("POST /localapi/v0/debug-dial-types?ip=100.64.0.2&network=tcp&port=80 "
                          "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                          cli_request_ok_empty)),
        0, "{}");
    cli_request_run(
        "rq-ping", CLI_REQUEST_ARGS("ping", "-c", "1", "100.64.0.2"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("POST /localapi/v0/ping?ip=100.64.0.2&size=0&type=disco "
                          "HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                          cli_request_ok_empty)),
        1, "pong from  () via disco in 0s\ndirect connection not established\n");
}

/* debug --file logs the file's size after log.Printf's local date and time. */
static void debug_file(void)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "rq-debug-file");
    char *argv[] = {"tailscale", api.flag, "debug", "--file=a b"}, out[256];
    struct cli_child cli;
    cli_child_start(&cli, 4, argv, CLI_STDOUT | CLI_STDERR);
    CHECK(fake_localapi_answer(&api,
                               "GET /localapi/v0/files/a%20b HTTP/1.1\r\n" CLI_REQUEST_HOST
                                   CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                               CLI_REQUEST_REPLY("200 OK", 0)));
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    fake_localapi_close(&api);
    CHECK(strlen(out) == sizeof "2006/01/02 15:04:05 " - 1 + sizeof "Size: 0\n" - 1);
    CHECK_STR(out + sizeof "2006/01/02 15:04:05 " - 1, "Size: 0\n");
}

static void streams(void)
{
    cli_request_run("rq-watch", CLI_REQUEST_ARGS("debug", "watch-ipn"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "GET /localapi/v0/watch-ipn-bus?mask="
                        "45056"
                        " HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP CLI_REQUEST_EMPTY,
                        CLI_REQUEST_REPLY("200 OK", 0))),
                    1, "EOF\n");
    cli_request_run("rq-logtap", CLI_REQUEST_ARGS("debug", "daemon-logs"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "GET /localapi/v0/logtap HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                            CLI_REQUEST_EMPTY,
                        CLI_REQUEST_REPLY("200 OK", 0))),
                    1, "EOF\n");
    cli_request_run(
        "rq-store", CLI_REQUEST_ARGS("debug", "dev-store-set", "--danger", "k", "v"),
        CLI_REQUEST_SEQ(CLI_REQUEST_X(
            "POST /localapi/v0/dev-set-state-store HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\n",
            CLI_REQUEST_REPLY("200 OK", 0))),
        0, "");
    cli_request_run("rq-proxy", CLI_REQUEST_ARGS("debug", "localapi", "POST", "x", "body"),
                    CLI_REQUEST_SEQ(CLI_REQUEST_X(
                        "POST /localapi/v0/x HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                        "Content-Length: 4\r\n\r\n",
                        cli_request_ok_empty)),
                    0, "# doing request POST /localapi/v0/x\n{}");
    cli_request_run(
        "rq-nc", CLI_REQUEST_ARGS("nc", "100.64.0.2", "80"),
        CLI_REQUEST_SEQ(
            CLI_REQUEST_X("GET /localapi/v0/status HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                              CLI_REQUEST_EMPTY,
                          status_running),
            CLI_REQUEST_X("POST /localapi/v0/dial HTTP/1.1\r\n" CLI_REQUEST_HOST CLI_REQUEST_CAP
                          "Connection: upgrade\r\nUpgrade: ts-dial\r\nDial-Network: tcp\r\n"
                          "Dial-Host: 100.64.0.2\r\nDial-Port: 80\r\n" CLI_REQUEST_EMPTY,
                          CLI_REQUEST_REPLY("400 Bad Request", 0))),
        1, "Dial(\"100.64.0.2\", 80): unexpected HTTP response: 400 Bad Request, \n");
}

int main(void)
{
    ordinary_calls();
    raw_and_deadline_calls();
    streams();
    debug_file();
    return 0;
}

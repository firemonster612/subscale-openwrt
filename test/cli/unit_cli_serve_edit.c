/* tailscale serve edits against a fake daemon: the ServeConfig each command POSTs back, and
 * what it prints. The node is node0.tail.test, 100.64.0.1. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <string.h>

static const char status[] =
    "{\"BackendState\":\"Running\",\"MagicDNSSuffix\":\"tail.test\","
    "\"TailscaleIPs\":[\"100.64.0.1\"],\"Self\":{\"DNSName\":\"node0.tail.test.\"}}";

/* One tailscale serve run on a node whose ServeConfig is config. */
struct serve_run {
    char *args[4];
    const char *config;
    unsigned statuses_after; /* status requests the confirmation makes after the save */
    char saved[1024];        /* the ServeConfig it POSTed */
    char out[1024];          /* stdout and stderr */
};
/* Runs r against a fake daemon; returns the exit code. */
static int serve(struct serve_run *r)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-serve-edit");
    char *argv[8] = {"tailscale", api.flag, "serve"};
    int argc = 3;
    for (unsigned i = 0; i < 4 && r->args[i]; i++)
        argv[argc++] = r->args[i];
    struct cli_child cli;
    cli_child_start(&cli, argc, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/serve-config ", "200 OK", r->config);
    fake_localapi_reply(&api, "GET /localapi/v0/status?peers=false ", "200 OK", status);
    fake_localapi_reply(&api, "POST /localapi/v0/serve-config ", "200 OK", "");
    CHECK(api.body_len < sizeof r->saved);
    memcpy(r->saved, api.body, api.body_len + 1);
    for (unsigned i = 0; i < r->statuses_after; i++)
        fake_localapi_reply(&api, "GET /localapi/v0/status?peers=false ", "200 OK", status);
    int code = cli_child_finish(&cli, r->out, sizeof r->out);
    fake_localapi_close(&api);
    return code;
}

static void web_proxy(void)
{
    struct serve_run r = {.args = {"--bg", "--http=8080", "3000"}, .config = "{}"};
    CHECK(serve(&r) == 0);
    CHECK_STR(r.saved,
              "{\"TCP\":{\"8080\":{\"HTTP\":true}},\"Web\":{\"node0.tail.test:8080\":"
              "{\"Handlers\":{\"/\":{\"Proxy\":\"http://127.0.0.1:3000\"}}}}}");
    CHECK_STR(r.out,
              "Available within your tailnet:\n\n"
              "http://node0.tail.test:8080/\n"
              "|-- proxy http://127.0.0.1:3000\n\n"
              "Serve started and running in the background.\n"
              "To disable the proxy, run: tailscale serve --http=8080 off\n");
}

/* A typed path is saved as url.URL writes it back: escaped where Go escapes it. */
static void web_proxy_path(void)
{
    struct serve_run r = {.args = {"--bg", "--http=8080", "http://127.0.0.1:03000/a b?q=x y"},
                          .config = "{}"};
    CHECK(serve(&r) == 0);
    CHECK_STR(r.saved,
              "{\"TCP\":{\"8080\":{\"HTTP\":true}},\"Web\":{\"node0.tail.test:8080\":"
              "{\"Handlers\":{\"/\":{\"Proxy\":\"http://127.0.0.1:3000/a%20b?q=x y\"}}}}}");
}

static void tcp_forward(void)
{
    struct serve_run r = {
        .args = {"--bg", "--tcp=5432", "5432"}, .config = "{}", .statuses_after = 1};
    CHECK(serve(&r) == 0);
    CHECK_STR(r.saved, "{\"TCP\":{\"5432\":{\"TCPForward\":\"127.0.0.1:5432\"}}}");
    CHECK_STR(r.out,
              "Available within your tailnet:\n\n"
              "|-- tcp://node0.tail.test:5432\n"
              "|-- tcp://100.64.0.1:5432\n"
              "|--> tcp://127.0.0.1:5432\n\n"
              "Serve started and running in the background.\n"
              "To disable the proxy, run: tailscale serve --tcp=5432 off\n");
}

/* Turning a web port off removes its TCP and Web entries and leaves the other ports. */
static void web_off(void)
{
    struct serve_run r = {
        .args = {"--http=8080", "off"},
        .config = "{\"TCP\":{\"22\":{\"TCPForward\":\"127.0.0.1:22\"},\"8080\":{\"HTTP\":true}},"
                  "\"Web\":{\"node0.tail.test:8080\":{\"Handlers\":{\"/\":{\"Proxy\":"
                  "\"http://127.0.0.1:3000\"}}}}}"};
    CHECK(serve(&r) == 0);
    CHECK_STR(r.saved, "{\"TCP\":{\"22\":{\"TCPForward\":\"127.0.0.1:22\"}}}");
    CHECK_STR(r.out, "");
}

int main(void)
{
    web_proxy();
    web_proxy_path();
    tcp_forward();
    web_off();
    return 0;
}

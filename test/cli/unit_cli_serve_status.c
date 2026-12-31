/* tailscale serve status for a web handler and for funnel status with Funnel on. Each config
 * and its expected output are the reference's in the serve-cli scenario transcript, with
 * the proxy's port (<port> there) fixed at 3000. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "base/fmt.h"
#include "cli_child.h"
#include <string.h>

/* tailscale <command> status against config; stdout and stderr into out, and the exit code. */
static int status_of(const char *command, const char *config, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-serve-status");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, (char *)command, "status"};
    cli_child_start(&cli, 4, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, "GET /localapi/v0/serve-config ", "200 OK", config);
    fake_localapi_reply(
        &api, "GET /localapi/v0/status?peers=false ", "200 OK",
        "{\"BackendState\":\"Running\",\"MagicDNSSuffix\":\"tail.test\","
        "\"TailscaleIPs\":[\"100.64.0.1\"],\"Self\":{\"DNSName\":\"node0.tail.test.\"}}");
    int code = cli_child_finish(&cli, out, cap);
    fake_localapi_close(&api);
    return code;
}

static void web_handler(void)
{
    char out[1024];
    CHECK(status_of("serve",
                    "{\"TCP\":{\"8081\":{\"HTTP\":true}},\"Web\":{\"node0.tail.test:8081\":"
                    "{\"Handlers\":{\"/\":{\"Proxy\":\"http://127.0.0.1:3000\"}}}}}",
                    out, sizeof out) == 0);
    CHECK_STR(out,
              "http://node0:8081 (tailnet only)\n"
              "http://node0.tail.test:8081 (tailnet only)\n"
              "|-- / proxy http://127.0.0.1:3000\n\n");
}

static void funnel_on(void)
{
    char out[1024];
    CHECK(status_of("funnel",
                    "{\"TCP\":{\"443\":{\"HTTPS\":true}},\"Web\":{\"node0.tail.test:443\":"
                    "{\"Handlers\":{\"/\":{\"Proxy\":\"http://127.0.0.1:3000\"}}}},"
                    "\"AllowFunnel\":{\"node0.tail.test:443\":true}}",
                    out, sizeof out) == 0);
    CHECK_STR(out,
              "\n# Funnel on:\n#     - https://node0.tail.test\n\n"
              "https://node0.tail.test (Funnel on)\n"
              "|-- / proxy http://127.0.0.1:3000\n\n");
}

/* Every kind of entry status prints, as the code printed it before its handler list and
 * lookups were restructured. */
static void every_entry(void)
{
    char out[2048];
    CHECK(
        status_of("serve",
                  "{\"TCP\":{\"443\":{\"HTTPS\":true},\"5432\":{\"TCPForward\":\"127.0.0.1:5432\","
                  "\"TerminateTLS\":\"node0.tail.test\"},\"8080\":{\"HTTP\":true}},"
                  "\"Web\":{\"node0.tail.test:443\":{\"Handlers\":{\"/\":{\"Proxy\":"
                  "\"http://127.0.0.1:3000\"},\"/static/\":{\"Path\":\"/srv/www\"},\"/hi\":{"
                  "\"Text\":\"hello world, this is long\"}}},\"node0.tail.test:8080\":{"
                  "\"Handlers\":{\"/\":{\"Text\":\"short\"}}}},"
                  "\"AllowFunnel\":{\"node0.tail.test:5432\":true,\"node0.tail.test:9999\":true},"
                  "\"Services\":{\"svc:db\":{\"TCP\":{\"5432\":{\"TCPForward\":"
                  "\"unix:/run/db.sock\"}}},\"svc:vpn\":{\"Tun\":true}}}",
                  out, sizeof out) == 0);
    CHECK_STR(out,
              "\n# Funnel on:\n"
              "#     - tcp://node0.tail.test:5432\n"
              "#     - https://node0.tail.test:9999\n\n"
              "|-- tcp://node0.tail.test:5432 (TLS-terminated TCP, Funnel on)\n"
              "|-- tcp://100.64.0.1:5432\n"
              "|--> tcp://127.0.0.1:5432\n\n"
              "https://node0.tail.test (tailnet only)\n"
              "|-- /        proxy http://127.0.0.1:3000\n"
              "|-- /hi      text  \"hello world, this...\"\n"
              "|-- /static/ path  /srv/www\n\n"
              "http://node0:8080 (tailnet only)\n"
              "http://node0.tail.test:8080 (tailnet only)\n"
              "|-- / text  \"short\"\n\n"
              "tcp://db.tail.test:5432 (tailnet only) (svc:db)\n"
              "|--> tcp://unix:/run/db.sock\n\n"
              "tun (L3 forwarding) (svc:vpn)\n\n\n"
              "Warning: funnel=on for node0.tail.test:9999, but no serve config\n"
              "         run: `tailscale serve --help` to see how to configure handlers\n");
}

int main(void)
{
    web_handler();
    funnel_on();
    every_entry();
    return 0;
}

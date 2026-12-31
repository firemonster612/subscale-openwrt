/* The ipnstate.Status fields the commands decode, seen through the commands that print them:
 * every field's key, type and length limit, and the fields a wrong type or an unknown key
 * leaves alone. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "cli_child.h"
#include <signal.h>
#include <string.h>

#define LONG40 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define LONG160 LONG40 LONG40 LONG40 LONG40
static const char status[] =
    "{\"BackendState\":\"Running\",\"AuthURL\":\"\",\"HaveNodeKey\":true,"
    "\"MagicDNSSuffix\":\"ts.net\",\"TailscaleIPs\":[\"100.64.0.1\",\"fd7a::1\",5],"
    "\"Health\":[\"first warning\",7,\"second warning\"],"
    "\"Self\":{\"ID\":\"n1\",\"PublicKey\":\"nodekey:self\",\"HostName\":\"self\","
    "\"DNSName\":\"self.ts.net.\",\"OS\":\"linux\",\"UserID\":1,\"Online\":true,"
    "\"TailscaleIPs\":[\"100.64.0.1\",\"fd7a::1\"],\"CapMap\":{\"other\":null}},"
    "\"Peer\":{"
    "\"nodekey:a\":{\"ID\":\"pa\",\"HostName\":\"alpha\",\"DNSName\":\"alpha.ts.net.\","
    "\"OS\":\"windows\",\"UserID\":2,\"Online\":true,\"Active\":true,\"CurAddr\":\"1.2.3.4:41641\","
    "\"RxBytes\":10,\"TxBytes\":20,\"TailscaleIPs\":[\"100.64.0.2\"]},"
    "\"nodekey:b\":{\"ID\":\"pb\",\"HostName\":\"" LONG160 "\",\"DNSName\":\"\",\"OS\":5,"
    "\"UserID\":\"2\",\"Online\":\"yes\",\"Active\":true,\"Relay\":\"fra\",\"RxBytes\":1.5,"
    "\"TailscaleIPs\":[\"100.64.0.3\"]},"
    "\"nodekey:c\":{\"ID\":\"pc\",\"HostName\":\"gamma\",\"DNSName\":\"gamma.ts.net.\","
    "\"OS\":\"macOS\",\"UserID\":3,\"AltSharerUserID\":2,\"Online\":false,"
    "\"LastSeen\":\"0001-01-01T00:00:00Z\",\"TailscaleIPs\":[\"100.64.0.4\"]},"
    "\"nodekey:d\":{\"ID\":\"pd\",\"HostName\":\"delta\",\"DNSName\":\"delta.ts.net.\","
    "\"OS\":\"linux\",\"UserID\":2,\"Online\":true,\"ExitNodeOption\":true,\"ExitNode\":true,"
    "\"Active\":true,\"PeerRelay\":\"100.64.0.9:7777:vni:3\","
    "\"Location\":{\"Country\":\"Sweden\",\"CountryCode\":\"SE\",\"City\":\"Stockholm\","
    "\"CityCode\":\"STO\",\"Priority\":5},"
    "\"CapMap\":{\"suggest-exit-node\":null},\"TailscaleIPs\":[\"100.64.0.5\"]},"
    "\"nodekey:e\":{\"ID\":\"pe\",\"HostName\":\"epsilon\",\"DNSName\":\"epsilon.ts.net.\","
    "\"OS\":\"linux\",\"UserID\":4,\"Online\":true,\"ExitNodeOption\":true,"
    "\"Location\":{\"Country\":\"Sweden\",\"CountryCode\":\"SE\",\"City\":\"Malmo\","
    "\"CityCode\":\"MMA\",\"Priority\":\"9\"},\"TailscaleIPs\":[\"100.64.0.6\"]},"
    "\"nodekey:f\":{\"ID\":\"pf\",\"HostName\":\"zeta\",\"DNSName\":\"zeta.ts.net.\","
    "\"OS\":\"linux\",\"UserID\":2,\"Online\":true,\"ShareeNode\":true,"
    "\"TailscaleIPs\":[\"100.64.0.7\"]}},"
    "\"User\":{\"1\":{\"LoginName\":\"me@example.com\"},\"2\":{\"LoginName\":\"you@example.com\"},"
    "\"3\":{\"LoginName\":5},\"4\":{\"LoginName\":\"" LONG160 "\"}}}";

static const char status_table[] =
    "100.64.0.1  self                                                                              "
    "                                                   me@                                        "
    "                                                                                      linux   "
    " -                                                    \n"
    "100.64.0.3  "
    "(\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\")  -                                                    "
    "                                                                                     active; "
    "relay \"fra\"; offline                         \n"
    "100.64.0.2  alpha                                                                             "
    "                                                   you@                                       "
    "                                                                                      windows "
    " active; direct 1.2.3.4:41641, tx 20 rx 10            \n"
    "100.64.0.5  delta                                                                             "
    "                                                   you@                                       "
    "                                                                                      linux   "
    " active; exit node; peer-relay 100.64.0.9:7777:vni:3  \n"
    "100.64.0.6  epsilon                                                                           "
    "                                                   "
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  linux    idle; offers exit node                            "
    "   \n"
    "100.64.0.4  gamma                                                                             "
    "                                                   you@                                       "
    "                                                                                      macOS   "
    " offline                                              \n"
    "\n"
    "# Health check:\n"
    "#     - first warning\n"
    "#     - second warning\n";
static const char exit_list[] =
    "\n"
    " IP             HOSTNAME           COUNTRY     CITY          STATUS       \n"
    " 100.64.0.5     delta.ts.net       Sweden      Any           selected     \n"
    " 100.64.0.6     epsilon.ts.net     Sweden      Malmo         -            \n"
    " 100.64.0.5     delta.ts.net       Sweden      Stockholm     selected     \n"
    "\n"
    "# To view the complete list of exit nodes for a country, use `tailscale exit-node list "
    "--filter=` followed by the country name.\n"
    "# To use an exit node, use `tailscale set --exit-node=` followed by the IP or hostname.\n"
    "# To have Tailscale suggest an exit node, use `tailscale exit-node suggest`.\n";
static const char ip_list[] = "100.64.0.1\n"
                              "fd7a::1\n";

static void expect(char **args, int argc, const char *want, int want_code)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-status-decode");
    char *argv[8] = {"tailscale", api.flag};
    for (int i = 0; i < argc; i++)
        argv[i + 2] = args[i];
    struct cli_child cli;
    cli_child_start(&cli, argc + 2, argv, CLI_STDOUT | CLI_STDERR);
    fake_localapi_reply(&api, NULL, "200 OK", status);
    static char out[8192];
    int code = cli_child_finish(&cli, out, sizeof out);
    fake_localapi_close(&api);
    if (code != want_code || strcmp(out, want)) {
        fd_printf(2, "%s: exit %d, output:\n", args[0], code);
        (void)write_all(2, out, strlen(out));
        CHECK(0);
    }
}

static void large_status(void)
{
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-status-large");
    char *argv[] = {"tailscale", api.flag, "ip"};
    struct cli_child cli;
    cli_child_start(&cli, 3, argv, CLI_STDOUT | CLI_STDERR);
    int fd = fake_localapi_accept(&api, "GET /localapi/v0/status ");
    CHECK(fd >= 0);
    static const char head[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
                               "{\"Peer\":{\"nodekey:a\":{\"AllowedIPs\":[";
    static const char tail[] = "]}},\"TailscaleIPs\":[\"100.64.0.1\"]}";
    CHECK(!write_all(fd, head, sizeof head - 1));
    for (unsigned i = 0; i < 65536; i++) {
        char route[64];
        size_t n = fmt(route, sizeof route, "%s\"fd12:3456:789a:bcde:1:%04x:aaaa:bbbb/128\"",
                       i ? "," : "", i);
        if (write_all(fd, route, n))
            break;
    }
    (void)write_all(fd, tail, sizeof tail - 1);
    close(fd);
    char out[256];
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    CHECK_STR(out, "100.64.0.1\n");
    fake_localapi_close(&api);
}

int main(void)
{
    expect((char *[]){"status"}, 1, status_table, 0);
    expect((char *[]){"exit-node", "list"}, 2, exit_list, 0);
    expect((char *[]){"ip"}, 1, ip_list, 0);
    large_status();
    return 0;
}

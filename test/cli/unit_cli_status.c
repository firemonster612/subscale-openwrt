/* Plain status: the map limit when an accepted login is waiting for its first map, a
 * backend state it does not know, a user table with more than 64 entries, and a
 * connection retried while the daemon is still starting. */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "../support/wrap.h"
#include "cli/cli_status.h"
#include "cli_child.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int startup_listener = -1;
static int startup_ready;

int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    int rc = __real_connect(fd, addr, len);
    if (startup_listener >= 0) {
        CHECK_INT(rc, -1);
        CHECK_INT(errno, ECONNREFUSED);
        CHECK(!listen(startup_listener, 4));
        CHECK_INT(write(startup_ready, "1", 1), 1);
        close(startup_ready);
        startup_listener = -1;
        errno = ECONNREFUSED;
    }
    return rc;
}
WRAP_STUB(connect);

static void status_during_daemon_startup(void)
{
    struct fake_localapi api;
    fake_localapi_bind(&api, "cli-status-startup");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "status", "--json"};
    int ready[2];
    CHECK(!pipe(ready));
    startup_listener = api.server;
    startup_ready = ready[1];
    cli_child_start(&cli, 4, argv, CLI_STDOUT | CLI_STDERR);
    startup_listener = -1;
    close(ready[1]);
    char started;
    CHECK_INT(read(ready[0], &started, 1), 1);
    close(ready[0]);
    fake_localapi_reply(&api, "GET /localapi/v0/status ", "200 OK",
                        "{\"BackendState\":\"Running\"}");
    char out[128];
    CHECK(!cli_child_finish(&cli, out, sizeof out));
    CHECK(strstr(out, "\"BackendState\":\"Running\""));
    fake_localapi_close(&api);
}

/* tailscale status against a LocalAPI answering body; its stdout into out, and its exit code. */
static int status_of(const char *body, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-status");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "status"};
    cli_child_start(&cli, 3, argv, CLI_STDOUT);
    fake_localapi_reply(&api, NULL, "200 OK", body);
    int code = cli_child_finish(&cli, out, cap);
    fake_localapi_close(&api);
    return code;
}

static void pending_first_map(void)
{
    static const char body[] =
        "{\"BackendState\":\"NeedsLogin\",\"Health\":[\"Tailscale is starting. "
        "Please wait.\",\"Tailscale could not apply the latest network map: "
        "this client's limit on peers (1024) was exceeded\"]}";
    char out[512];
    CHECK(status_of(body, out, sizeof out) == 1);
    CHECK_STR(out,
              "Logged out.\n\n# Health check:\n#     - Tailscale could not apply the "
              "latest network map: this client's limit on peers (1024) was exceeded\n");
}

static void long_health_warning(void)
{
    char warning[561], body[640], out[640];
    memset(warning, 'x', sizeof warning - 1);
    warning[sizeof warning - 1] = 0;
    fmt(body, sizeof body, "{\"BackendState\":\"NoState\",\"Health\":[\"%s\"]}", warning);
    CHECK(status_of(body, out, sizeof out) == 1);
    CHECK(strstr(out, warning));
}

/* An unknown state is none of the known ones, NoState included: its health is not shown. */
static void unknown_state(void)
{
    char out[512];
    CHECK(status_of("{\"BackendState\":\"Bogus\",\"Health\":[\"h\"]}", out, sizeof out) == 1);
    CHECK_STR(out, "unexpected state: Bogus\n");
}

/* Peers alike but for their IPs sort IPv4 first, then IPv6 by address, and print each IP
 * in Go's spelling: compressed zeros, full groups, IPv4-mapped in dotted decimal. */
static void ipv6_peers(void)
{
    static const char body[] =
        "{\"BackendState\":\"Running\",\"Self\":{\"DNSName\":\"self.ts.net.\","
        "\"TailscaleIPs\":[\"fd7a:115c:a1e0::1\"]},\"Peer\":{"
        "\"nodekey:a\":{\"DNSName\":\"p.ts.net.\","
        "\"TailscaleIPs\":[\"fd7a:115c:a1e0:ab12:4843:cd96:6258:b240\"]},"
        "\"nodekey:b\":{\"DNSName\":\"p.ts.net.\",\"TailscaleIPs\":[\"fd7a:115c:a1e0::9\"]},"
        "\"nodekey:c\":{\"DNSName\":\"p.ts.net.\",\"TailscaleIPs\":[\"100.64.0.10\"]},"
        "\"nodekey:d\":{\"DNSName\":\"p.ts.net.\",\"TailscaleIPs\":[\"::ffff:100.64.0.2\"]}}}";
    char out[1024];
    CHECK(status_of(body, out, sizeof out) == 0);
    CHECK_STR(out,
              "fd7a:115c:a1e0::1                        self.ts.net  -    offline  \n"
              "100.64.0.10                              p.ts.net     -    offline  \n"
              "::ffff:100.64.0.2                        p.ts.net     -    offline  \n"
              "fd7a:115c:a1e0::9                        p.ts.net     -    offline  \n"
              "fd7a:115c:a1e0:ab12:4843:cd96:6258:b240  p.ts.net     -    offline  \n");
}

/* Sharees and location-based exit nodes are left out, and the latter add a pointer to
 * exit-node list; an exit node in use is listed whatever its name. */
static void hidden_peers(void)
{
    static const char body[] =
        "{\"BackendState\":\"Running\",\"Self\":{\"DNSName\":\"self.\","
        "\"TailscaleIPs\":[\"100.64.0.1\"]},\"Peer\":{"
        "\"nodekey:a\":{\"DNSName\":\"se-sto.mullvad.ts.net.\",\"ExitNodeOption\":true,"
        "\"TailscaleIPs\":[\"100.64.0.2\"]},"
        "\"nodekey:b\":{\"DNSName\":\"us-nyc.mullvad.ts.net.\",\"ExitNodeOption\":true,"
        "\"ExitNode\":true,\"TailscaleIPs\":[\"100.64.0.3\"]},"
        "\"nodekey:c\":{\"DNSName\":\"shared.\",\"ShareeNode\":true,"
        "\"TailscaleIPs\":[\"100.64.0.4\"]}}}";
    char out[1024];
    CHECK(status_of(body, out, sizeof out) == 0);
    CHECK_STR(out,
              "100.64.0.1  self                   -    offline                   \n"
              "100.64.0.3  us-nyc.mullvad.ts.net  -    idle; exit node; offline  \n"
              "\n# To see the full list of exit nodes, including location-based exit "
              "nodes, run `tailscale exit-node list`  \n");
}

/* More users than the 64 an old table held, or as many as the build's peers. */
enum {
    MANY = CLI_MAX_PEERS < 65 ? CLI_MAX_PEERS : 65
};
static void status_with_many_users(void)
{
    char body[8192];
    size_t n = fmt(body, sizeof body, "{\"BackendState\":\"Running\",\"User\":{");
    for (unsigned i = 1; i <= MANY; i++)
        n += fmt(body + n, sizeof body - n, "%s\"%u\":{\"LoginName\":\"user%u@example.com\"}",
                 i == 1 ? "" : ",", i, i);
    n += fmt(body + n, sizeof body - n, "},\"Peer\":{");
    for (unsigned i = 1; i <= MANY; i++)
        n += fmt(body + n, sizeof body - n,
                 "%s\"nodekey:%u\":{\"UserID\":%u,\"DNSName\":\"peer%u\"}", i == 1 ? "" : ",", i, i,
                 i);
    n += fmt(body + n, sizeof body - n, "}}");
    CHECK(n < sizeof body);

    struct fake_localapi api;
    fake_localapi_open(&api, "cli-status-users");
    struct cli_child cli;
    char *argv[] = {"tailscale", api.flag, "status", "--self=false"};
    cli_child_start(&cli, 4, argv, CLI_STDOUT);
    char out[4096];
    fake_localapi_reply(&api, NULL, "200 OK", body);
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0);
    fake_localapi_close(&api);

    for (unsigned i = 1; i <= MANY; i++) {
        char peer[16], owner[16];
        fmt(peer, sizeof peer, "peer%u ", i);
        fmt(owner, sizeof owner, " user%u@ ", i);
        const char *row = strstr(out, peer);
        CHECK(row);
        const char *end = strchr(row, '\n'), *name = strstr(row, owner);
        CHECK(end && name && name < end);
    }
}

int main(void)
{
    status_during_daemon_startup();
    pending_first_map();
    long_health_warning();
    unknown_state();
    ipv6_peers();
    hidden_peers();
    status_with_many_users();
    return 0;
}

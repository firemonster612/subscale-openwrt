/* Auth-key files and start request bounds for up and login. */
#define _GNU_SOURCE
#include "../prefs/routes_fixture.h"
#include "../support/fake_localapi.h"
#include "base/fmt.h"
#include "cli/cli.h"
#include "cli/cli_prefs_edit.h"
#include "cli/cli_scratch.h"
#include "cli/cli_up.h"
#include "cli_child.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka_authkey.h"
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void auth_key_file(void)
{
    char path[1024], error[1200], input[TKA_AUTHKEY_MAX + 1], key[TKA_AUTHKEY_MAX + 1];
    int fd = scratch_file(path, sizeof path, "cli-authkey");
    size_t n;
    CHECK(!cli_auth_key_read(path, key, &n) && n == 0 && !*key);

    const char line[] = "\xc2\xa0\t tskey-auth-example \xe3\x80\x80\n";
    CHECK(!write_all(fd, line, sizeof line - 1));
    CHECK(!cli_auth_key_read(path, key, &n) && n == 18 && !strcmp(key, "tskey-auth-example"));

    memset(input, 'a', sizeof input);
    CHECK(lseek(fd, 0, SEEK_SET) == 0 && !write_all(fd, input, sizeof input - 1));
    CHECK(!cli_auth_key_read(path, key, &n) && n == sizeof key - 1 && !key[n]);
    CHECK(!memcmp(key, input, n));

    CHECK(!write_all(fd, "\n", 1) && !close(fd));
    CHECK(cli_auth_key_read(path, key, &n));
    fmt(error, sizeof error, "read %s: this client's limit of 1023 bytes was exceeded", path);
    CHECK_STR(cli_error_text(), error);

    CHECK(!unlink(path));
    CHECK(cli_auth_key_read(path, key, &n));
    fmt(error, sizeof error, "open %s: no such file or directory", path);
    CHECK_STR(cli_error_text(), error);

    CHECK(!mkdir(path, 0700));
    CHECK(cli_auth_key_read(path, key, &n));
    fmt(error, sizeof error, "read %s: is a directory", path);
    CHECK(!strcmp(cli_error_text(), error) && !rmdir(path));
}

static void max_routes(struct ipn_prefs *p)
{
    static char routes[IPN_ROUTES_JSON + 1];
    size_t n = 0;
    for (unsigned i = 0; i < IPN_MAX_ROUTES; i++)
        n += fmt(routes + n, sizeof routes - n, "%c\"ffff:ffff:ffff:ffff:ffff:ffff:ffff:%04x/128\"",
                 i ? ',' : '[', 0x1000 + i);
    fmt(routes + n, sizeof routes - n, "]");
    routes_fixture_set(p, routes);
}

static void max_raw_list(char *buf, size_t size)
{
    memset(buf, 'x', size - 1);
    memcpy(buf, "[\"", 2);
    memcpy(buf + size - 3, "\"]", 3);
}

static void start_request_bound(void)
{
    struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_STAGED);
    memset(prefs.hostname, 'h', sizeof prefs.hostname - 1);
    char tag[sizeof prefs.raw_advertise_tags - sizeof "[\"tag:\"]" + 1];
    memset(tag, 't', sizeof tag - 1);
    tag[sizeof tag - 1] = 0;
    fmt(prefs.raw_advertise_tags, sizeof prefs.raw_advertise_tags, "[\"tag:%s\"]", tag);
    max_routes(&prefs);
    max_raw_list(prefs.raw_drive_shares, sizeof prefs.raw_drive_shares);

    struct json_w w;
    char key[TKA_AUTHKEY_MAX], decoded[TKA_AUTHKEY_MAX + 1];
    memset(key, 'a', sizeof key);
    CHECK(!cli_up_request(&w, &prefs, key, sizeof key) && !w.overflow);
    size_t n;
    const char *auth = json_value_member(w.buf, w.len, "AuthKey", &n);
    CHECK(auth && !json_value_string_n(auth, n, decoded, sizeof decoded, &n));
    CHECK(n == sizeof key && !memcmp(decoded, key, n));
    cli_json_body_give();

    memset(key, '\1', sizeof key);
    CHECK(cli_up_request(&w, &prefs, key, sizeof key) && w.overflow);
    CHECK_STR(cli_error_text(), "start request JSON is too large");
    cli_json_body_give();
}

static void masked_request_bound(void)
{
    struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_STAGED);
    max_routes(&prefs);
    memset(prefs.control_url, '\1', sizeof prefs.control_url - 1);
    memset(prefs.hostname, '\1', sizeof prefs.hostname - 1);
    memset(prefs.auto_exit_node, '\1', sizeof prefs.auto_exit_node - 1);
    memset(prefs.operator_user, '\1', sizeof prefs.operator_user - 1);
    memset(prefs.profile_name, '\1', sizeof prefs.profile_name - 1);
    max_raw_list(prefs.raw_advertise_tags, sizeof prefs.raw_advertise_tags);
    max_raw_list(prefs.raw_advertise_services, sizeof prefs.raw_advertise_services);
    max_raw_list(prefs.raw_relay_server_static_endpoints,
                 sizeof prefs.raw_relay_server_static_endpoints);
    max_raw_list(prefs.raw_drive_shares, sizeof prefs.raw_drive_shares);
    ipn_prefs_mask mask = {0};
    memset(mask, 1, IPF_CONFIG);
    struct json_w w;
    CHECK(!cli_prefs_edit_body(&w, &prefs, mask));
    CHECK(w.buf[w.len - 1] == '}');
    size_t n;
    const char *routes = json_value_member(w.buf, w.len, "AdvertiseRoutes", &n);
    CHECK(routes && n == strlen(routes_fixture_get(&prefs)) &&
          !memcmp(routes, routes_fixture_get(&prefs), n));
    const char *relay_set = json_value_member(w.buf, w.len, "RelayServerStaticEndpointsSet", &n);
    CHECK(relay_set && n == 4 && !memcmp(relay_set, "true", n));
}

static void watch_notification(const char *first, const char *rest, char *out, size_t cap)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-up");
    char *args[] = {"tailscale", api.flag, "up", "--json", "--reset"};
    struct cli_child cli;
    cli_child_start(&cli, 5, args, CLI_STDOUT | CLI_STDERR);
    const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    const char no_content[] = "HTTP/1.1 204 No Content\r\n\r\n";
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status ", ok));
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/prefs ", ok));
    int watch = fake_localapi_accept(&api, "GET /localapi/v0/watch-ipn-bus?");
    CHECK(watch >= 0 && !write_all(watch, first, strlen(first)));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/check-prefs ", ok));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/start ", no_content));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/login-interactive ", no_content));
    if (*rest)
        CHECK(!write_all(watch, rest, strlen(rest)));
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status?peers=false ", ok));
    CHECK(!cli_child_finish(&cli, out, cap));
    close(watch);
    fake_localapi_close(&api);
}

static void split_notification(void)
{
    char whole[256], split[256];
    watch_notification("HTTP/1.1 200 OK\r\n\r\n{\"State\":6}\n", "", whole, sizeof whole);
    /* The preceding line has a complete approval state but an incomplete JSON object. */
    watch_notification("HTTP/1.1 200 OK\r\n\r\n{\"State\":3,\n{\"Sta", "te\":6}\n", split,
                       sizeof split);
    CHECK_STR(whole, "{\n  \"BackendState\": \"Running\"\n}\n");
    CHECK_STR(whole, split);
}

/* runUp: SIGINT or SIGTERM while up waits for Running cancels the wait, which the CLI
 * reports as Go's context.Canceled on stderr, exiting 1. */
static void interrupted(int sig)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-up-interrupted");
    char *args[] = {"tailscale", api.flag, "up", "--reset"}, out[256];
    struct cli_child cli;
    cli_child_start(&cli, 4, args, CLI_STDOUT | CLI_STDERR);
    const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    const char no_content[] = "HTTP/1.1 204 No Content\r\n\r\n";
    const char waiting[] = "HTTP/1.1 200 OK\r\n\r\n{\"State\":2}\n";
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/status ", ok));
    CHECK(fake_localapi_answer(&api, "GET /localapi/v0/prefs ", ok));
    int watch = fake_localapi_accept(&api, "GET /localapi/v0/watch-ipn-bus?");
    CHECK(watch >= 0 && !write_all(watch, waiting, strlen(waiting)));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/check-prefs ", ok));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/start ", no_content));
    CHECK(fake_localapi_answer(&api, "POST /localapi/v0/login-interactive ", no_content));
    CHECK(!kill(cli.pid, sig));
    CHECK(cli_child_finish(&cli, out, sizeof out) == 1);
    CHECK_STR(out, "context canceled\n");
    close(watch);
    fake_localapi_close(&api);
}

int main(void)
{
    auth_key_file();
    start_request_bound();
    masked_request_bound();
    split_notification();
    interrupted(SIGINT);
    interrupted(SIGTERM);
    return 0;
}

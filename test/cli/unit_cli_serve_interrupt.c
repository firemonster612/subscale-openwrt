/* Ctrl-C ends a foreground `tailscale serve` at once, exit 0 as runServe's canceled watch
 * returns nil, whichever wait it lands in: the banner's long wait, or one the flag the old
 * handler set was never checked before (a LocalAPI reply that has not come). */
#define _GNU_SOURCE
#include "../support/fake_localapi.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "cli_child.h"
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* In the CLI's process: an indefinite wait starts 100 ms late, so the SIGINT the test sends
 * on seeing the banner lands between the CLI's last check and its wait, where a handler that
 * only set a flag lost it. */
int __real_poll(struct pollfd *fds, nfds_t n, int timeout);
int __wrap_poll(struct pollfd *fds, nfds_t n, int timeout)
{
    if (timeout < 0)
        (void)nanosleep(&(struct timespec){0, 100000000}, NULL);
    return __real_poll(fds, n, timeout);
}
WRAP_STUB(poll);
static const char status[] =
    "{\"BackendState\":\"Running\",\"Self\":{\"DNSName\":\"node1.tail.test.\","
    "\"TailscaleIPs\":[\"100.64.0.1\"]},\"CurrentTailnet\":{\"MagicDNSSuffix\":\"tail.test\"}}";

static void reply(struct fake_localapi *api, const char *request, const char *body)
{
    char response[512];
    fmt(response, sizeof response, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(body),
        body);
    CHECK(fake_localapi_answer(api, request, response));
}
/* `tailscale serve 8080` up to the request that sets the foreground config, which it
 * leaves unanswered; the bus watch's socket, which stays open, is in *watch. */
static int start_serve(struct fake_localapi *api, struct cli_child *cli, int *watch)
{
    char *args[] = {"tailscale", api->flag, "serve", "8080"};
    cli_child_start(cli, 4, args, CLI_STDOUT | CLI_STDERR);
    reply(api, "GET /localapi/v0/serve-config ", "{}");
    reply(api, "GET /localapi/v0/status?peers=false ", status);
    reply(api, "GET /localapi/v0/status?peers=false ", status);
    reply(api, "POST /localapi/v0/query-feature?feature=serve ", "{\"Complete\":true}");
    *watch = fake_localapi_accept(api, "GET /localapi/v0/watch-ipn-bus?");
    const char session[] = "HTTP/1.1 200 OK\r\n\r\n{\"SessionID\":\"abc\"}\n";
    CHECK(*watch >= 0 && !write_all(*watch, session, sizeof session - 1));
    int set = fake_localapi_accept(api, "POST /localapi/v0/serve-config ");
    CHECK(set >= 0);
    return set;
}
static void interrupted(int answered)
{
    struct fake_localapi api;
    fake_localapi_open(&api, "cli-serve-interrupt");
    struct cli_child cli;
    int watch, set = start_serve(&api, &cli, &watch);
    char out[512];
    if (answered) {
        const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        CHECK(!write_all(set, ok, sizeof ok - 1));
        size_t used = 0;
        while (!strstr(out, "Press Ctrl+C to exit.\n")) {
            ssize_t n = read(cli.output, out + used, sizeof out - used - 1);
            CHECK(n > 0);
            out[used += (size_t)n] = 0;
        }
    }
    CHECK(!kill(cli.pid, SIGINT));
    CHECK(cli_child_finish(&cli, out, sizeof out) == 0 && !*out);
    close(set);
    close(watch);
    fake_localapi_close(&api);
}
int main(void)
{
    interrupted(0);
    interrupted(1);
    return 0;
}

/* Connection setup and teardown: a failed TCP dial advances through the resolved addresses
 * before reconnect backoff, an unfinished HTTP/2 setup trips the watchdog, and backing off
 * closes everything that rode on the connection before ipn hears of the failure. */
#define _GNU_SOURCE
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "control/control.h"
#include "control/control_dial.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int peer;
static void accept_peer(struct loop_fd *f, uint32_t events)
{
    (void)events;
    union sockaddr_inet address;
    peer = sock_tcp_accept(f->fd, &address);
    CHECK(peer >= 0);
    loop_stop();
}
static void status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    if (s->err)
        fd_printf(2, "backoff before reaching working address: %s\n", s->err);
    CHECK(!s->err);
}
static int keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k)
{
    (void)ctx;
    (void)a;
    (void)k;
    return CONTROL_KEYS_FAIL;
}

static void check(const char *ip, int expire_first)
{
    CHECK(!loop_init());
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, ip));
    struct loop_fd listener = {.fd = listener_open(&addr, 0), .events = EPOLLIN, .cb = accept_peer};
    CHECK(!loop_add(&listener));
    peer = -1;

    char url[64], path[256];
    int hosts = scratch_file(path, sizeof path, "uts-control-hosts");
    char entries[128];
    size_t bytes = fmt(entries, sizeof entries, "127.0.0.2 control.test\n%s control.test\n", ip);
    CHECK(bytes < sizeof entries && !write_all(hosts, entries, bytes));
    close(hosts);
    resolve_set_paths(NULL, path);
    fmt(url, sizeof url, "http://control.test:%u", (unsigned)addr.port);
    const struct control_cb cb = {.status = status, .login_keys = keys};
    control_test_start(url, "{}", &cb);
    control_login(0, NULL);
    control_unschedule();
    uint64_t started = loop_now();
    control_work(NULL);
    CHECK(!unlink(path));
    if (expire_first) {
        CHECK(control_phase_current() == CONTROL_PHASE_CONNECTING);
        CHECK(control_test_watchdog() >= started + 2000 &&
              control_test_watchdog() <= loop_now() + 2000);
        control_watchdog_set(0);
        loop_drive(0); /* the watchdog fires before the loop polls the socket */
        control_unschedule();
        started = loop_now();
        control_work(NULL);
        /* The last address: the full connect timeout. */
        CHECK(control_phase_current() == CONTROL_PHASE_CONNECTING);
        CHECK(control_test_watchdog() >= started + 10000 &&
              control_test_watchdog() <= loop_now() + 10000);
    }

    loop_drive_run(2000);
    CHECK(peer >= 0);
    char request[8];
    CHECK(loop_drive_recv(peer, request, sizeof request) == sizeof request);
    CHECK(!memcmp(request, "GET /key", sizeof request));
    control_shutdown();
    loop_del(&listener);
    close(listener.fd);
    close(peer);
    resolve_set_paths(NULL, NULL);
}

/* A truncated early payload, or one without SETTINGS, trips the connection watchdog;
 * SETTINGS starts the map poll. */
static void setup_deadline(void)
{
    const uint8_t early[] = {0xff, 0xff, 0xff, 'T', 'S', 0, 0, 0, 2, '{', '}'};
    for (unsigned step = 0; step < 3; step++) {
        control_test_logged_in(&(const struct control_cb){.status = control_test_status,
                                                          .login_keys = control_test_keys});
        int pair[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
        control_test_socket(pair[0]);
        control_watchdog_set(0);
        size_t n = sizeof early - (step == 0);
        CHECK(!control_start_h2(control_noise_write));
        CHECK(!control_plaintext(NULL, early, n));
        if (step < 2) {
            CHECK(!control_request_stream(CONTROL_KIND_POLL) &&
                  !control_request_stream(CONTROL_KIND_LITE));
            control_test_expire_watchdog();
        } else {
            CHECK(!control_test_receive(H2_WIRE_SETTINGS, 0, 0, NULL, 0));
            loop_drive(0);
            CHECK(control_request_stream(CONTROL_KIND_POLL) && !control_failure());
        }
        control_shutdown();
        close(pair[1]);
    }
}

/* The login server URL: a scheme, a DNS name or bracketed IPv6 literal, a port, nothing else. */
static void server_urls(void)
{
    static const struct {
        const char *url, *host, *authority;
        uint16_t port;
    } good[] = {{"https://example.com", "example.com", "example.com", 443},
                {"http://login.example-1.test:8080/", "login.example-1.test",
                 "login.example-1.test:8080", 8080},
                {"http://[::1]:9", "::1", "[::1]:9", 9},
                {"https://[fd7a:115c:a1e0::1]", "fd7a:115c:a1e0::1", "[fd7a:115c:a1e0::1]", 443}};
    for (unsigned i = 0; i < sizeof good / sizeof *good; i++) {
        struct control_url u;
        CHECK(!control_url_parse(&u, good[i].url));
        CHECK(!strcmp(u.host, good[i].host) && !strcmp(u.authority, good[i].authority));
        CHECK(u.port == good[i].port && u.https == (good[i].url[4] == 's'));
    }
    static const char *const bad[] = {
        "ftp://example.com", "https://",          "http://[127.0.0.1]", "http://ex_ample.com",
        "http://h:0",        "http://h:",         "http://h:65536",     "http://h/path",
        "http://h?x",        "http://h#x",        "http://-h",          "http://h-",
        "http://a..b",       "http://[::1]x",     "http://[::1",        "http://a:b:c",
        "http://user@h",     "HTTP://example.com"};
    struct control_url u;
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(control_url_parse(&u, bad[i]) == -1);
    CHECK(control_conn_init(bad[0], NULL) == -1);
}
/* Backing off closes the connection before ipn hears of the failure: the status callback
 * finds the socket shut and no stream, map poll or HTTP/2 state left, and a map that waited to
 * be reported was reported once, before it. A request that rode on the connection ends after
 * that callback, from the loop. */
static int close_peer;
static char close_order[4];
static unsigned close_events;
static void closed_status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    if (!s->err) {
        if (s->nm)
            close_order[close_events++] = 'M';
        return;
    }
    char byte;
    while (recv(close_peer, &byte, 1, MSG_DONTWAIT) > 0) {
    }
    CHECK(recv(close_peer, &byte, 1, MSG_DONTWAIT) == 0);
    CHECK(!s->in_map_poll && control_phase_current() == CONTROL_PHASE_IDLE);
    CHECK(!control_request_stream(CONTROL_KIND_REGISTER) &&
          !control_request_stream(CONTROL_KIND_POLL) &&
          !control_request_stream(CONTROL_KIND_LITE) && !control_request_sending() &&
          !control_register_reply()->done);
    CHECK(!control_h2_started());
    close_order[close_events++] = 'S';
}
static void closed_request(void *ctx, unsigned status, const char *body, size_t len)
{
    (void)ctx;
    (void)body;
    (void)len;
    CHECK(!status);
    close_order[close_events++] = 'R';
}
static void close_on_backoff(void)
{
    control_test_logged_in(
        &(const struct control_cb){.status = closed_status, .login_keys = control_test_keys});
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    close_peer = pair[1];
    close_events = 0;
    control_test_socket(pair[0]);
    control_test_session(control_noise_write);
    control_work(NULL);
    const struct control_rpc request = {.method = "POST",
                                        .path = "/machine/test",
                                        .body = "{}",
                                        .len = 2,
                                        .style = CONTROL_REQUEST_RAW};
    CHECK(!control_noise_request(&request, closed_request, NULL));
    loop_drive(0);
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    CHECK(control_request_stream(CONTROL_KIND_POLL) && control_request_stream(CONTROL_KIND_LITE) &&
          control_test_report()->in_map_poll && !control_failure() && !close_events);
    control_problem("control transport closed");
    control_unschedule();
    control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF && close_events == 2);
    loop_drive(0);
    CHECK(close_events == 3 && !memcmp(close_order, "MSR", 3));
    control_shutdown();
    close(pair[1]);
}
int main(void)
{
    server_urls();
    check("127.0.0.1", 0);
    check("127.0.0.1", 1);
    check("::1", 0);
    setup_deadline();
    close_on_backoff();
    return 0;
}

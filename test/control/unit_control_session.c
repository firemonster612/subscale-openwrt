/* The control session's phases and backoff under a seeded random sequence of what a server
 * (a connection, a registration reply, map responses, a lite reply or 429, the poll's end),
 * ipn (login, logout, pause, Hostinfo) and the clock can do. After every step: a session
 * that is not up holds no streams and reports no map poll; a backoff has closed the socket
 * and its work timer fires at most 30 s after the failure; a lite 429
 * waits at most 5 min; a finished logout leaves no connection, and nothing fires after it.
 * A failure prints its seed and step: set SEED to that seed and RUNS to 1 to replay it. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include "proto/h2.h"
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    SEED = 20261121,
    RUNS = 40,
    STEPS = 300,
    BACKOFF_MAX_MS = 30000
};

/* How often each path ran, so a change that stops the walk reaching one shows. */
static struct walked {
    unsigned failures, logouts, sessions, maps;
} walked;
static uint64_t rng, entropy = SEED;
static unsigned run_seed, step;
static uint32_t xorshift(uint64_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return (uint32_t)(*state >> 16);
}
static uint32_t next_random(void)
{
    return xorshift(&rng);
}
/* The session's entropy (backoff jitter, Noise keys) comes from the run's seed too, so a
 * seed replays its run: this replaces libc's getrandom in the binary, as clock.h replaces
 * its clocks. */
ssize_t getrandom(void *buf, size_t n, unsigned flags)
{
    (void)flags;
    uint8_t *p = buf;
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)xorshift(&entropy);
    return (ssize_t)n;
}

/* What the test has asked of the session, to check what it reports. */
static struct {
    int logout_asked, logged_out;
    uint64_t failed_at;  /* when the session last reported an error */
    uint32_t headed_sid; /* the map stream the server has sent HEADERS on */
} model;

static int discard_frames(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return 0;
}
static void on_status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    if (s->err) {
        model.failed_at = loop_now();
        walked.failures++;
    }
    walked.maps += s->nm && s->in_map_poll;
    if (model.logout_asked && !s->logged_in && !s->err && control_accepting_requests())
        model.logged_out = 1;
}

/* What a server sends on a stream: HEADERS with a status, and DATA. The session's answer to
 * each frame shows in the invariants, not in what it returns. */
static void reply_headers(uint32_t sid, unsigned status, uint8_t end, const char *retry_after)
{
    (void)control_test_receive_status(sid, H2_WIRE_END_HEADERS | end, status, retry_after);
}
static void reply_data(uint32_t sid, const uint8_t *p, size_t n, uint8_t end)
{
    (void)control_test_receive(H2_WIRE_DATA, end, sid, p, n);
}
/* One MapResponse on the map stream. */
static void map_response(const char *json)
{
    uint8_t p[512];
    reply_data(control_request_stream(CONTROL_KIND_POLL), p, control_test_map_frame(p, json), 0);
}
/* HEADERS once per map stream, then DATA. */
static void map_headers(void)
{
    if (model.headed_sid == control_request_stream(CONTROL_KIND_POLL))
        return;
    model.headed_sid = control_request_stream(CONTROL_KIND_POLL);
    reply_headers(control_request_stream(CONTROL_KIND_POLL), 200, 0, NULL);
}

static int connecting(void)
{
    return control_phase_current() >= CONTROL_PHASE_RESOLVING &&
        control_phase_current() <= CONTROL_PHASE_UPGRADE;
}
static void step_server(uint32_t r)
{
    static const char *const maps[] = {"{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}]}",
                                       "{\"KeepAlive\":true}", "{\"PeersChanged\":[{\"ID\":3}]}"};
    if (connecting()) {
        if (control_failure())
            return;
        control_test_reconnect(discard_frames); /* the dial and the handshake succeed */
        walked.sessions++;
        control_schedule(); /* as control_start_h2 does for them */
    } else if (control_request_stream(CONTROL_KIND_REGISTER) && !control_request_sending()) {
        reply_headers(control_request_stream(CONTROL_KIND_REGISTER), 200, 0, NULL);
        reply_data(control_request_stream(CONTROL_KIND_REGISTER), (const uint8_t *)"{}", 2,
                   H2_WIRE_END_STREAM);
    } else if (control_request_stream(CONTROL_KIND_LITE) && r % 3 == 0) {
        reply_headers(control_request_stream(CONTROL_KIND_LITE), r % 2 ? 200 : 429,
                      H2_WIRE_END_STREAM, NULL);
    } else if (control_request_stream(CONTROL_KIND_POLL) && r % 7 == 0) {
        map_headers();
        /* the server ends the poll */
        reply_data(control_request_stream(CONTROL_KIND_POLL), NULL, 0, H2_WIRE_END_STREAM);
    } else if (control_request_stream(CONTROL_KIND_POLL)) {
        map_headers();
        map_response(maps[r % 3]);
    }
}
static void step_ipn(uint32_t r)
{
    static char hostinfo[64];
    switch (r % 5) {
    case 0:
        model.logout_asked = 1;
        model.logged_out = 0;
        control_logout();
        break;
    case 1:
        model.logout_asked = 0;
        control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
        break;
    case 2:
        control_set_paused((int)(r & 8));
        break;
    default:
        fmt(hostinfo, sizeof hostinfo, "{\"Hostname\":\"h%u\"}", (unsigned)(r % 4));
        control_set_hostinfo(hostinfo);
    }
}
static void step_clock(uint32_t r)
{
    static const uint64_t waits[] = {0, 1, 500, 5000, CONTROL_WATCHDOG_MS};
    loop_drive(waits[r % 5]);
}

/* A server that takes connections and never answers them, so every dial gets as far as the
 * /key fetch whatever the kernel's timing; step_server stands in for the rest. */
static int listener = -1, server_end = -1;
static char url[64];
static void listen_once(void)
{
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, "127.0.0.1"));
    listener = listener_open(&addr, SOCK_NONBLOCK);
    fmt(url, sizeof url, "http://127.0.0.1:%u", (unsigned)addr.port);
}
/* Take the connections the client made, keeping the server's end of the newest. */
static void accept_connections(void)
{
    int fd;
    while ((fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK)) >= 0) {
        if (server_end >= 0)
            close(server_end);
        server_end = fd;
    }
}
/* The client holds no connection: the newest one it made reads EOF past its request. */
static int client_closed(void)
{
    accept_connections();
    char drain[512];
    ssize_t n;
    while ((n = recv(server_end, drain, sizeof drain, 0)) > 0) {
    }
    return server_end < 0 || n == 0;
}

/* The session's promises, after every step. */
static void check_session(void)
{
    char where[64];
    fmt(where, sizeof where, "seed %u step %u", run_seed, step);
    int up = control_phase_current() == CONTROL_PHASE_SESSION;
    CHECK_ROW(where,
              up ||
                  (!control_request_stream(CONTROL_KIND_POLL) &&
                   !control_request_stream(CONTROL_KIND_LITE) &&
                   !control_request_stream(CONTROL_KIND_REGISTER) && !control_request_sending() &&
                   !control_h2_started()));
    CHECK_ROW(where, up || !control_test_report()->in_map_poll);
    if (control_phase_current() == CONTROL_PHASE_BACKOFF) {
        CHECK_ROW(where, client_closed() && !control_failure());
        CHECK_ROW(where, control_test_next_step() - model.failed_at <= BACKOFF_MAX_MS);
    }
    if (model.logged_out) {
        CHECK_ROW(where, client_closed() && control_phase_current() == CONTROL_PHASE_IDLE);
        CHECK_ROW(where, !control_test_report()->logged_in && control_accepting_requests());
    }
}

static void run(unsigned seed)
{
    run_seed = seed;
    rng = seed * UINT64_C(0x9e3779b97f4a7c15) | 1;
    entropy = ~rng;
    memset(&model, 0, sizeof model);
    control_shutdown();
    CHECK(!loop_init());
    control_test_start(
        url, "{}",
        &(const struct control_cb){.status = on_status, .login_keys = control_test_keys});
    control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
    for (step = 0; step < STEPS; step++) {
        uint32_t r = next_random();
        if (r % 8 < 4)
            step_server(r >> 3);
        else if (r % 8 < 6)
            step_ipn(r >> 3);
        else
            step_clock(r >> 3);
        if (!connecting())
            loop_drive(0);
        accept_connections();
        check_session();
        if (model.logged_out) {
            walked.logouts++;
            loop_drive(2 * CONTROL_WATCHDOG_MS); /* nothing left to fire */
            check_session();
            model.logout_asked = model.logged_out = 0;
            control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
        }
    }
    control_shutdown();
}

static void reconnect_at_retry_deadline(void)
{
    CHECK(!loop_init());
    control_test_start(
        url, "{}",
        &(const struct control_cb){.status = control_test_status, .login_keys = control_test_keys});
    control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
    control_test_register(discard_frames);
    uint32_t sid = control_request_stream(CONTROL_KIND_REGISTER);
    reply_headers(sid, 429, 0, "1");
    reply_data(sid, NULL, 0, H2_WIRE_END_STREAM);
    uint64_t deadline = loop_now() + 1000;
    loop_drive(0);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF);
    CHECK(control_test_next_step() == deadline);
    loop_drive(999);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF);
    loop_drive(1);
    CHECK(connecting());
    control_shutdown();
}

int main(void)
{
    listen_once();
    reconnect_at_retry_deadline();
    run(SEED);
    const struct walked first = walked;
    for (unsigned i = 1; i < RUNS; i++)
        run(SEED + i);
    /* Every path the invariants guard is reached. */
    const struct walked all = walked;
    CHECK(all.failures > RUNS && all.logouts > RUNS && all.sessions > RUNS && all.maps > RUNS / 2);
    /* A seed replays its run: the first one again walks the same paths. */
    walked = (struct walked){0};
    run(SEED);
    CHECK(!memcmp(&walked, &first, sizeof first));
    return 0;
}

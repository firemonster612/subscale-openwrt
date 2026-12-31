/* The control session's steps driven directly, without a server: lite updates, the map
 * stream, request bodies and the status callback, one behaviour per case. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include "proto/h2.h"
#include "proto/json_write.h"
#include "proto/ts2021.h"
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* What the first status callback does to the session. */
static enum status_action {
    STATUS_ACTION_NONE,
    STATUS_ACTION_LOGIN,
    STATUS_ACTION_LOGOUT,
    STATUS_ACTION_SHUTDOWN
} status_action;
static unsigned status_calls;
static void count_status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    (void)s;
    status_calls++;
    if (status_calls != 1)
        return;
    if (status_action == STATUS_ACTION_LOGIN)
        control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
    if (status_action == STATUS_ACTION_LOGOUT)
        control_logout();
    if (status_action == STATUS_ACTION_SHUTDOWN)
        control_shutdown();
}
static void logged_in(void)
{
    const struct control_cb cb = {.status = count_status, .login_keys = control_test_keys};
    control_test_logged_in(&cb);
    status_calls = 0;
    status_action = STATUS_ACTION_NONE;
}
/* Whether control's map has a response mid-parse, which refuses another map's feed. */
static int map_parsing(void)
{
    static uint8_t arena[256];
    static struct netmap other;
    netmap_init(&other, arena, sizeof arena);
    int busy = netmap_feed(&other, (const uint8_t *)" ", 1) == NETMAP_BUSY;
    netmap_abort(&other);
    return busy;
}
static uint8_t sent_body[CONTROL_REQUEST_CAP + 1];
static size_t sent_len;
static unsigned sent_frames, sent_ends;
static int record_frame(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    struct h2_wire_frame f = h2_wire_frame(p, n);
    if (f.head.type == H2_WIRE_DATA) {
        CHECK(n <= TS2021_MAX_PLAINTEXT && sent_len + f.len <= sizeof sent_body);
        memcpy(sent_body + sent_len, f.payload, f.len);
        sent_len += f.len;
        sent_frames++;
        sent_ends += f.head.flags & H2_WIRE_END_STREAM;
    }
    return 0;
}
static void session(void)
{
    control_test_session(record_frame);
}

static void logout_refused(void)
{
    static const uint8_t goaway[8];
    static const uint8_t refused[] = {0, 0, 0, H2_WIRE_REFUSED_STREAM};
    for (unsigned i = 0; i < 2; i++) {
        logged_in();
        session();
        control_work(NULL);
        control_logout();
        control_work(NULL);
        uint32_t sid = control_request_stream(CONTROL_KIND_REGISTER);
        CHECK(sid > 1);
        if (i)
            CHECK(!control_test_receive(H2_WIRE_RST_STREAM, 0, sid, refused, sizeof refused));
        else
            CHECK(!control_test_receive(H2_WIRE_GOAWAY, 0, 0, goaway, sizeof goaway));
        control_work(NULL);
        CHECK(!status_calls && control_phase_current() != CONTROL_PHASE_SESSION);

        control_test_reconnect(record_frame);
        sent_len = sent_ends = 0;
        control_work(NULL);
        CHECK(control_request_stream(CONTROL_KIND_REGISTER) == 1 && sent_ends == 1);
        sent_body[sent_len] = 0;
        CHECK(strstr((const char *)sent_body, "\"Expiry\":\"1970-01-01T00:02:03Z\""));
        if (i)
            CHECK(!control_test_receive(H2_WIRE_GOAWAY, 0, 0, goaway, sizeof goaway));
        else
            control_test_register_reply(1, "{}");
        control_work(NULL);
        CHECK(status_calls == 1 && !control_test_report()->logged_in);
        CHECK(!!control_test_report()->err == i);
        loop_drive(1000);
        CHECK(status_calls == 1 && control_phase_current() == CONTROL_PHASE_IDLE);
        control_shutdown();
    }
}
static unsigned pressure_headers, pressure_ends;
static uint32_t pressure_sid;
/* Record frame ordering while retaining the real Noise/socket backpressure. */
static int pressure_write(void *ctx, const uint8_t *p, size_t n)
{
    int rc = control_noise_write(ctx, p, n);
    if (rc)
        return rc;
    struct h2_wire_frame f = h2_wire_frame(p, n);
    if (f.head.type == H2_WIRE_HEADERS) {
        CHECK(!pressure_sid);
        pressure_sid = f.head.sid;
        pressure_headers++;
    }
    if (f.head.type == H2_WIRE_DATA) {
        CHECK(pressure_sid && f.head.sid == pressure_sid);
        if (f.head.flags & H2_WIRE_END_STREAM) {
            pressure_sid = 0;
            pressure_ends++;
        }
    }
    return 0;
}
/* A Hostinfo advertising up to routes IPv6 /128s, as many as fit in cap. */
static size_t routes_hostinfo(char *hi, size_t cap, unsigned routes)
{
    struct json_w w;
    json_w_init(&w, hi, cap);
    json_obj(&w);
    json_key(&w, "RoutableIPs");
    json_arr(&w);
    for (unsigned i = 0; i < routes && w.len + 64 < cap; i++) {
        char route[64];
        int n = fmt(route, sizeof route, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:%x/128", i);
        json_str(&w, route, (size_t)n);
    }
    json_arr_end(&w);
    json_obj_end(&w);
    CHECK(!w.overflow);
    hi[w.len] = 0;
    return w.len;
}
/* A 429 to a lite update holds the next one for its Retry-After, at most five minutes, while
 * the map poll goes on. */
static void lite_update_rate_limited(const char *retry_after, uint64_t held_ms)
{
    logged_in();
    session();
    control_work(NULL);
    uint32_t lite = control_request_stream(CONTROL_KIND_LITE),
             map = control_request_stream(CONTROL_KIND_POLL);
    CHECK(lite && map);
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    const struct h2_field field = {.name = "retry-after",
                                   .value = retry_after,
                                   .name_len = 11,
                                   .value_len = strlen(retry_after)};
    control_headers(NULL, lite, 429, &field);
    control_end(NULL, lite, 0);
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_POLL) == map && control_test_report()->in_map_poll &&
          !control_request_stream(CONTROL_KIND_LITE));
    control_test_feed_map("{\"PeersChanged\":[{\"ID\":2}]}");
    for (uint64_t waited = 0, step; waited < held_ms - 1; waited += step) {
        step = held_ms - 1 - waited < 60000 ? held_ms - 1 - waited : 60000;
        loop_drive(step);
        control_test_feed_map("{\"KeepAlive\":true}"); /* the map poll's watchdog */
    }
    control_work(NULL);
    CHECK(netmap_state(control_netmap())->peers.first.off &&
          !control_request_stream(CONTROL_KIND_LITE));
    loop_drive(1);
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE) > lite &&
          control_request_stream(CONTROL_KIND_POLL) == map && !control_failure());
    control_shutdown();
}

/* The status callback for a map may log in, log out or shut down, and runs once. */
static void status_callback_may_end_the_session(void)
{
    for (enum status_action action = STATUS_ACTION_LOGIN; action <= STATUS_ACTION_SHUTDOWN;
         action++) {
        logged_in();
        status_action = action;
        uint8_t joined[1024];
        size_t n = control_test_map_frame(joined, "{\"Node\":{\"ID\":1}}");
        n += control_test_map_frame(joined + n, "{\"PeersChanged\":[{\"ID\":2}]}");
        control_map_data(joined, n);
        if (!status_calls)
            control_work(NULL);
        CHECK(status_calls == 1);
    }
    control_shutdown();
}

/* A lite update that failed goes out again after the backoff; an acknowledged one counts
 * only the generation it carried. */
static void failed_lite_update_sent_again(void)
{
    logged_in();
    session();
    CHECK(control_request(CONTROL_KIND_LITE) == 0);
    uint32_t sid = control_request_stream(CONTROL_KIND_LITE);
    control_set_hostinfo("{\"Hostname\":\"new\"}");
    control_headers(NULL, sid, 503,
                    &(const struct h2_field){
                        .name = "retry-after", .value = "1", .name_len = 11, .value_len = 1});
    control_end(NULL, sid, 0);
    control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF);
    session();
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE));
    sid = control_request_stream(CONTROL_KIND_LITE);
    control_set_hostinfo("{\"Hostname\":\"newer\"}");
    control_headers(NULL, sid, 200, &(const struct h2_field){.name = "", .value = ""});
    control_end(NULL, sid, 0);
    CHECK(control_lite_due());
    sent_len = 0;
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE));
    sent_body[sent_len] = 0;
    CHECK(strstr((char *)sent_body, "\"newer\""));
    control_shutdown();
}

/* Each streaming poll starts from an empty map session, and a frame that fails its
 * checksum never commits. */
static void each_poll_starts_a_fresh_map(void)
{
    logged_in();
    session();
    CHECK(control_request(CONTROL_KIND_POLL) == 0);
    control_test_feed_map("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}],\"DNSConfig\":{\"Domains\":["
                          "\"old\"]},\"Domain\":\"old\"}");
    CHECK(!control_failure());
    control_close_connection();
    session();
    CHECK(control_request(CONTROL_KIND_POLL) == 0);
    control_test_feed_map("{\"KeepAlive\":true}");
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    CHECK(!control_failure() && control_test_report()->in_map_poll);
    const struct nm_state *st = netmap_state(control_netmap());
    CHECK(!st->peers.first.off && !st->dns.off && !st->domain.len);
    control_close_connection();
    session();
    CHECK(control_request(CONTROL_KIND_POLL) == 0);
    control_test_feed_map("{\"Domain\":\"new\"}");
    CHECK(control_failure() && !strcmp(control_failure(), "initial MapResponse lacked node") &&
          !control_test_report()->in_map_poll);
    logged_in();
    control_test_feed_map("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}]}");
    const struct nm_state *active = netmap_state(control_netmap());
    uint8_t bad[512];
    size_t n = control_test_map_frame(bad, "{\"Node\":{\"ID\":9}}");
    bad[8] |= 4;
    put_le32(bad, (uint32_t)n);
    memset(bad + n, 0, 4);
    control_map_data(bad, n);
    CHECK(!control_failure() && netmap_state(control_netmap()) == active && map_parsing());
    control_map_data(bad + n, 4);
    CHECK(control_failure() && netmap_state(control_netmap()) == active && map_parsing());
    control_close_connection();
    const struct nm_node *self = netmap_self(control_netmap());
    CHECK(!map_parsing() && self->id == 1);
    control_shutdown();
}

/* A lite update has its own watchdog, which map frames do not extend and its reply's end
 * stops. */
static void lite_watchdog_apart_from_map_watchdog(void)
{
    logged_in();
    session();
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE) && control_request_stream(CONTROL_KIND_POLL));
    loop_drive(1000);
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    loop_drive(CONTROL_WATCHDOG_MS - 1001);
    CHECK(!control_failure());
    loop_drive(1);
    CHECK(control_failure() && !strcmp(control_failure(), "map response long-poll timed out!"));
    control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF &&
          !control_request_stream(CONTROL_KIND_LITE));
    session();
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_LITE));
    control_headers(NULL, control_request_stream(CONTROL_KIND_LITE), 200,
                    &(const struct h2_field){.name = "", .value = ""});
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    loop_drive(1000);
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    loop_drive(CONTROL_WATCHDOG_MS - 1);
    CHECK(!control_failure() && control_phase_current() == CONTROL_PHASE_SESSION);
    control_shutdown();
}

/* A request body goes out only with credit in both the connection and stream windows. */
static void request_body_waits_for_both_windows(void)
{
    logged_in();
    control_test_session_no_credit(record_frame);
    static char hi[CONTROL_HOSTINFO_MAX];
    size_t len = routes_hostinfo(hi, sizeof hi, IPN_MAX_ROUTES);
    control_set_hostinfo(hi);
    sent_len = sent_frames = sent_ends = 0;
    CHECK(control_request(CONTROL_KIND_REGISTER) == 0 &&
          control_request_stream(CONTROL_KIND_REGISTER));
    CHECK(!sent_frames);
    CHECK(!control_test_receive_credit(0, CONTROL_REQUEST_CAP));
    control_work(NULL);
    CHECK(!sent_frames);
    CHECK(!control_test_receive_credit(control_request_stream(CONTROL_KIND_REGISTER),
                                       CONTROL_REQUEST_CAP));
    control_work(NULL);
    CHECK(sent_frames > 1 && sent_ends == 1 && sent_len > len);
    CHECK(sent_len < sizeof sent_body);
    sent_body[sent_len] = 0;
    CHECK(strstr((char *)sent_body, hi));
    control_shutdown();
}

/* RegisterRequest.NLKey is the network-lock key from control_opts, or zeros. */
static void nl_key_from_options(void)
{
    logged_in();
    session();
    sent_len = 0;
    CHECK(control_request(CONTROL_KIND_REGISTER) == 0);
    sent_body[sent_len] = 0;
    CHECK(strstr((char *)sent_body,
                 "\"NLKey\":\"nlpub:"
                 "0000000000000000000000000000000000000000000000000000000000000000\""));
    struct control_opts o = control_test_opts("http://127.0.0.1", "{}");
    o.nl_pub = KEY_AT(struct nl_public, control_test_key);
    const struct control_cb cb = {.status = count_status, .login_keys = control_test_keys};
    for (unsigned i = 0; i < 2; i++) {
        control_shutdown();
        CHECK(control_start(&o, &cb, NULL) == 0);
        session();
        sent_len = 0;
        CHECK(control_request(CONTROL_KIND_REGISTER) == 0);
        sent_body[sent_len] = 0;
        CHECK(strstr((char *)sent_body,
                     "\"NLKey\":\"nlpub:"
                     "0100000000000000000000000000000000000000000000000000000000000000\""));
    }
    control_shutdown();
}

/* A Hostinfo change after a lite update was sent goes out in another one; an unchanged
 * one does not. */
static void hostinfo_change_after_lite_sent_again(void)
{
    logged_in();
    session();
    char hi[64] = "{\"Hostname\":\"old\"}";
    control_set_hostinfo(hi);
    CHECK(control_request(CONTROL_KIND_LITE) == 0);
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    CHECK(!control_lite_due());
    strcpy(hi, "{\"Hostname\":\"new\"}");
    control_set_hostinfo(hi);
    CHECK(control_lite_due());
    sent_len = 0;
    control_work(NULL);
    sent_body[sent_len] = 0;
    CHECK(strstr((char *)sent_body, hi));
    control_end(NULL, control_request_stream(CONTROL_KIND_LITE), 0);
    control_set_hostinfo("{\"Hostname\":\"new\"}");
    CHECK(!control_lite_due());
    control_shutdown();
}

/* The published map stays as it was until a new poll's first full map commits. */
static void published_map_kept_until_new_poll_commits(void)
{
    logged_in();
    session();
    CHECK(control_request(CONTROL_KIND_POLL) == 0);
    control_test_feed_map("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}]}");
    control_work(NULL);
    const struct netmap *published = control_test_report()->nm;
    control_close_connection();
    session();
    CHECK(control_request(CONTROL_KIND_POLL) == 0);
    CHECK(control_test_report()->nm == published && netmap_state(published)->self.off &&
          netmap_state(published)->peers.first.off);
    control_test_feed_map("{\"KeepAlive\":true}");
    CHECK(netmap_state(published)->self.off && netmap_state(published)->peers.first.off);
    control_test_feed_map("{\"Node\":{\"ID\":1}}");
    CHECK(!netmap_state(control_test_report()->nm)->peers.first.off);
    control_shutdown();
}

/* A body waiting on a full socket holds back the next request's HEADERS. */
static void body_backpressure_holds_next_headers(void)
{
    logged_in();
    int pair[2], small = 1024;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    CHECK(!setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small));
    struct loop_fd *io = control_test_socket(pair[0]);
    /* Credit enough for both bodies that only the socket holds them back. */
    control_test_session_window(pressure_write, 2 * CONTROL_REQUEST_CAP);
    CHECK(!control_test_receive_credit(0, 2 * CONTROL_REQUEST_CAP));
    static char hi[CONTROL_HOSTINFO_MAX];
    (void)routes_hostinfo(hi, sizeof hi, ~0u); /* the largest Hostinfo */
    control_set_hostinfo(hi);
    /* A full socket and a slow reader: a body no larger than Hostinfo's bound still
     * outlasts the room for the next request's HEADERS. */
    static const uint8_t junk[512];
    while (send(pair[0], junk, sizeof junk, 0) > 0) {
    }
    CHECK(!control_request(CONTROL_KIND_LITE));
    unsigned blocked = 0;
    for (unsigned i = 0; i < 2 * CONTROL_REQUEST_CAP / 1024 + 100 &&
         (control_request_sending() || !control_request_stream(CONTROL_KIND_POLL)) &&
         !control_failure();
         i++) {
        uint8_t drain[1024];
        (void)recv(pair[1], drain, sizeof drain, 0);
        io->cb(io, EPOLLOUT);
        control_work(NULL);
        if (!control_request_sending() && !control_request_stream(CONTROL_KIND_POLL))
            blocked++;
    }
    CHECK(!control_failure() && blocked && control_request_stream(CONTROL_KIND_POLL) &&
          !control_request_sending());
    CHECK(pressure_headers == 2 && pressure_ends == 2 && !pressure_sid);
    control_shutdown();
    close(pair[1]);
    control_shutdown();
}

static int saw_startup_memory, saw_retry_backoff;

static void check_log_line(const char *line, size_t n)
{
    CHECK(n && line[n - 1] == '\n' && (n < 2 || line[n - 2] != '\n'));
    static const char startup[] = "control: static memory";
    static const char retry[] = "; backoff: ";
    if (n >= sizeof startup - 1 && !memcmp(line, startup, sizeof startup - 1))
        saw_startup_memory = 1;
    if (memmem(line, n, retry, sizeof retry - 1))
        saw_retry_backoff = 1;
}

int main(void)
{
    if (UTS_HAS_LOGTAIL)
        log_printf_tap(check_log_line);
    lite_update_rate_limited("1", 1000);
    lite_update_rate_limited("600", 300000);
    status_callback_may_end_the_session();
    logout_refused();
    failed_lite_update_sent_again();
    each_poll_starts_a_fresh_map();
    lite_watchdog_apart_from_map_watchdog();
    request_body_waits_for_both_windows();
    nl_key_from_options();
    hostinfo_change_after_lite_sent_again();
    published_map_kept_until_new_poll_commits();
    body_backpressure_holds_next_headers();
    if (UTS_HAS_LOGTAIL) {
        CHECK(saw_startup_memory);
        CHECK(saw_retry_backoff);
    }
    return 0;
}

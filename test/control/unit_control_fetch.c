/* Exercise cancellation, bounded responses and slot reuse at the control request seam.
 * The test clock lets a request reach its deadline. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control_fixture.h"
#include "proto/h2.h"
#include <stdint.h>
#include <string.h>

static unsigned received, cancelled, writes, post_bodies;
static uint32_t opened_sid; /* the stream of the last HEADERS the session wrote */
static unsigned rpc_received, exchanged;
static void rpc_response(void *ctx, unsigned status, const char *body, size_t n)
{
    (void)ctx;
    CHECK(status == 403 && n == 6 && !memcmp(body, "denied", 6));
    rpc_received++;
}
/* An exchange reply bigger than its buffer arrives as a full buffer with its status. */
static void too_big(void *ctx, unsigned status, const char *body, size_t n)
{
    (void)ctx;
    (void)body;
    CHECK(status == 200 && n == 4);
    exchanged++;
}
/* Requests without an owner share the NULL ctx; each callback records its own calls. */
static struct {
    unsigned calls, status;
} outcomes[2];
static void outcome(unsigned i, unsigned status)
{
    outcomes[i].calls++;
    outcomes[i].status = status;
}
static void first(void *ctx, unsigned status, const char *body, size_t n)
{
    (void)ctx;
    (void)body;
    (void)n;
    outcome(0, status);
}
static void second(void *ctx, unsigned status, const char *body, size_t n)
{
    (void)ctx;
    (void)body;
    (void)n;
    outcome(1, status);
}
static int write_frame(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    struct h2_wire_frame f = h2_wire_frame(p, n);
    if (f.head.type == H2_WIRE_HEADERS)
        opened_sid = f.head.sid;
    if (f.head.type == H2_WIRE_DATA && f.len == 2 && !memcmp(f.payload, "{}", 2))
        post_bodies++;
    writes++;
    return 0;
}
static int response(void *ctx, const char *body, size_t n)
{
    (void)ctx;
    if (!body)
        cancelled++;
    else {
        CHECK(n == 2 && !memcmp(body, "{}", 2));
        received++;
    }
    return 0;
}
static const struct control_cb callbacks = {.status = control_test_status,
                                            .login_keys = control_test_keys};
static void setup(void)
{
    control_test_logged_in(&callbacks);
    control_test_session(write_frame);
}
static void deliver(uint32_t sid, size_t n)
{
    control_test_receive_ok(sid);
    static char body[CONTROL_FETCH_BODY + 1];
    memset(body, ' ', n);
    memcpy(body, "{}", 2);
    int fits = n <= CONTROL_FETCH_BODY;
    CHECK(!control_test_receive(H2_WIRE_DATA, fits ? H2_WIRE_END_STREAM : 0, sid, body, n));
    if (fits)
        return;
    /* Trailers: one literal field "x: y" without indexing, ending the stream. */
    static const uint8_t trailer[] = {0, 1, 'x', 1, 'y'};
    CHECK(!control_test_receive(H2_WIRE_HEADERS, H2_WIRE_END_HEADERS | H2_WIRE_END_STREAM, sid,
                                trailer, sizeof trailer));
}
/* One NULL-ctx request timing out, or a reset hitting two, ends each request alone
 * with its own callback run exactly once. */
static void anonymous_requests_end_alone(void)
{
    setup();
    const struct control_rpc request = {.method = "POST",
                                        .path = "/machine/anonymous",
                                        .body = "{}",
                                        .len = 2,
                                        .style = CONTROL_REQUEST_RAW};
    memset(outcomes, 0, sizeof outcomes);
    CHECK(!control_noise_request(&request, first, NULL));
    loop_drive(1);
    test_clock_skip(20000);
    CHECK(!control_noise_request(&request, second, NULL));
    loop_drive(1);
    uint32_t sid = opened_sid;
    test_clock_skip(15000); /* past the first request's 30 s deadline, not the second's */
    loop_drive(1);
    CHECK(outcomes[0].calls == 1 && outcomes[0].status == 0 && !outcomes[1].calls);
    CHECK(control_fetch_headers(sid, 403));
    CHECK(control_fetch_end(sid, 0));
    loop_drive(1);
    CHECK(outcomes[0].calls == 1 && outcomes[1].calls == 1 && outcomes[1].status == 403);

    memset(outcomes, 0, sizeof outcomes);
    CHECK(!control_noise_request(&request, first, NULL));
    CHECK(!control_noise_request(&request, second, NULL));
    loop_drive(1);
    control_fetch_end_all(CONTROL_FETCH_END_DISCONNECTED);
    loop_drive(1);
    CHECK(outcomes[0].calls == 1 && outcomes[0].status == 0);
    CHECK(outcomes[1].calls == 1 && outcomes[1].status == 0);
}

/* A GET callback that starts its next request, taking the slot it was called from, then
 * refuses the response: the next request runs with its own callback, not a retry of this. */
static unsigned followed;
static int follow(void *ctx, const char *body, size_t n)
{
    (void)ctx;
    (void)n;
    followed += body != NULL;
    return 0;
}
static int restart_and_refuse(void *ctx, const char *body, size_t n)
{
    (void)n;
    if (body)
        CHECK(!control_noise_get("/next", follow, ctx));
    return -1;
}
static void callback_reuses_slot(void)
{
    setup();
    int owner;
    CHECK(!control_noise_get("/first", restart_and_refuse, &owner));
    loop_drive(1);
    uint32_t first_sid = opened_sid;
    deliver(first_sid, 2);
    loop_drive(1);
    loop_drive(1);
    CHECK(opened_sid != first_sid);
    deliver(opened_sid, 2);
    loop_drive(1);
    CHECK(followed == 1);
}

static void reset_stream(uint32_t sid, uint32_t code)
{
    uint8_t payload[4];
    put_be32(payload, code);
    CHECK(!control_test_receive(H2_WIRE_RST_STREAM, 0, sid, payload, sizeof payload));
}
/* The server's GOAWAY: it processed streams up to last and ends with INTERNAL_ERROR. */
static int goaway(uint32_t last)
{
    uint8_t payload[8];
    put_be32(payload, last);
    put_be32(payload + 4, H2_WIRE_INTERNAL_ERROR);
    return control_test_receive(H2_WIRE_GOAWAY, 0, 0, payload, sizeof payload);
}

static void wait_offline(void)
{
    test_clock_shortest_wait_ms = INT_MAX;
    loop_drive(100);
    CHECK(test_clock_shortest_wait_ms > 10);
}

static void wait_for_session(void)
{
    control_test_logged_in(&callbacks); /* no session yet */
    const struct control_rpc request = {.method = "POST",
                                        .path = "/wait-for-session",
                                        .body = "{}",
                                        .len = 2,
                                        .style = CONTROL_REQUEST_RAW};
    memset(outcomes, 0, sizeof outcomes);
    unsigned before = writes;
    CHECK(!control_noise_request(&request, first, NULL));
    CHECK(!control_noise_request(&request, second, NULL));
    wait_offline();
    control_fetch_end_all(CONTROL_FETCH_END_DISCONNECTED);
    wait_offline();
    CHECK(writes == before && !outcomes[0].calls && !outcomes[1].calls);

    test_clock_skip(30000);
    loop_drive(1);
    CHECK(outcomes[0].calls == 1 && !outcomes[0].status);
    CHECK(outcomes[1].calls == 1 && !outcomes[1].status);

    CHECK(!control_noise_request(&request, first, NULL));
    wait_offline();
    before = post_bodies;
    control_test_session(write_frame);
    control_work(NULL);
    loop_drive(1);
    CHECK(post_bodies == before + 1 && outcomes[0].calls == 1);
    deliver(opened_sid, 2);
    loop_drive(1);
    CHECK(outcomes[0].calls == 2 && outcomes[0].status == 200);
}

static void stream_refusals(void)
{
    setup();
    const struct control_rpc request = {
        .method = "POST", .path = "/retry", .body = "{}", .len = 2, .style = CONTROL_REQUEST_RAW};
    memset(outcomes, 0, sizeof outcomes);
    post_bodies = 0;
    CHECK(!control_noise_request(&request, first, NULL));
    loop_drive(1);
    reset_stream(1, H2_WIRE_REFUSED_STREAM);
    loop_drive(1);
    CHECK(post_bodies == 2 && opened_sid == 3 && !outcomes[0].calls);
    reset_stream(3, H2_WIRE_REFUSED_STREAM);
    loop_drive(1);
    CHECK(post_bodies == 2 && outcomes[0].calls == 1 && !outcomes[0].status);

    CHECK(!control_noise_request(&request, first, NULL));
    loop_drive(1);
    reset_stream(5, H2_WIRE_CANCEL);
    loop_drive(1);
    CHECK(post_bodies == 3 && outcomes[0].calls == 2 && !outcomes[0].status);

    CHECK(!control_noise_request(&request, second, NULL));
    loop_drive(1);
    CHECK(!goaway(5));
    CHECK(control_failure());
    control_unschedule();
    control_fetch_end_all(CONTROL_FETCH_END_DISCONNECTED);
    control_test_reconnect(write_frame);
    loop_drive(1);
    CHECK(post_bodies == 5 && opened_sid == 1 && !outcomes[1].calls);
    deliver(1, 2);
    loop_drive(1);
    CHECK(outcomes[1].calls == 1 && outcomes[1].status == 200);

    /* A new interactive login ends a request that GOAWAY left for the next connection. */
    CHECK(!control_noise_request(&request, first, NULL));
    loop_drive(1);
    CHECK(!goaway(1));
    CHECK(post_bodies == 6 && control_failure() && outcomes[0].calls == 2);
    control_login(CONTROL_LOGIN_INTERACTIVE, NULL);
    control_unschedule();
    control_fetch_end_all(CONTROL_FETCH_END_DISCONNECTED);
    control_test_reconnect(write_frame);
    loop_drive(1);
    CHECK(post_bodies == 6 && outcomes[0].calls == 3 && !outcomes[0].status);
    loop_drive(1);
    CHECK(outcomes[0].calls == 3);
}

int main(void)
{
    setup();
    int owners[CONTROL_FETCH_MAX + 1];
    for (unsigned i = 0; i < CONTROL_FETCH_MAX; i++)
        CHECK(!control_noise_get("https://control.test/machine/ssh/action/test", response,
                                 &owners[i]));
    CHECK(control_noise_get("/duplicate", response, &owners[0]) == -1);
    CHECK(control_noise_get("/overflow", response, &owners[CONTROL_FETCH_MAX]) == -1);
    loop_drive(1);
    unsigned before = writes;
    control_noise_cancel(&owners[0]);
    CHECK(writes == before + 1 && !control_failure());
    CHECK(!control_noise_get("/reuse", response, &owners[0]));
    loop_drive(1);
    uint32_t sid = opened_sid;
    deliver(sid, 2);
    loop_drive(1);
    CHECK(received == 1 && !cancelled && !control_failure());
    CHECK(!control_noise_get("/oversize", response, &owners[0]));
    loop_drive(1);
    sid = opened_sid;
    deliver(sid, CONTROL_FETCH_BODY + 1);
    loop_drive(1);
    CHECK(received == 1);
    control_fetch_end_all(CONTROL_FETCH_END_FOR_GOOD);
    loop_drive(1);
    CHECK(cancelled == CONTROL_FETCH_MAX && received == 1);
    setup();
    const struct control_rpc request = {.method = "POST",
                                        .path = "/machine/id-token",
                                        .body = "{}",
                                        .len = 2,
                                        .style = CONTROL_REQUEST_RAW};
    CHECK(!control_noise_request(&request, rpc_response, &owners[0]));
    loop_drive(1);
    sid = opened_sid;
    CHECK(control_fetch_headers(sid, 403));
    CHECK(control_fetch_data(sid, (const uint8_t *)"denied", 6));
    CHECK(control_fetch_end(sid, 0));
    loop_drive(1);
    CHECK(rpc_received == 1);
    if (UTS_HAS_TAILNETLOCK) {
        /* Only tailnet lock's exchanges read replies into their own buffer. */
        char small[4];
        struct control_rpc exchange = request;
        exchange.reply = small;
        exchange.reply_cap = sizeof small;
        CHECK(!control_noise_post(&exchange, too_big, &owners[1]));
        loop_drive(1);
        sid = opened_sid;
        CHECK(control_fetch_headers(sid, 200));
        CHECK(control_fetch_data(sid, (const uint8_t *)"{}", 2));
        CHECK(control_fetch_data(sid, (const uint8_t *)"{}{}", 4));
        CHECK(control_fetch_end(sid, 0));
        loop_drive(1);
        CHECK(exchanged == 1);
    }
    for (unsigned i = 0; i < 1000; i++) {
        if (i % 3)
            CHECK(!control_noise_get("/reuse", response, &owners[0]));
        else
            CHECK(!control_noise_request(&request, rpc_response, &owners[0]));
        if (i % 2)
            loop_drive(1);
        control_noise_cancel(&owners[0]);
        CHECK(!control_failure());
    }
    loop_drive(1);
    CHECK(received == 1 && cancelled == CONTROL_FETCH_MAX);
    anonymous_requests_end_alone();
    stream_refusals();
    wait_for_session();
    callback_reuses_slot();
    return 0;
}

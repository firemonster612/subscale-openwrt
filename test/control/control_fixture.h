/* The control client set up for a test: one key for every role, netmap memory, callbacks
 * that accept everything, and a session entered the way the handshake enters it, with the
 * HTTP/2 frames it sends going to the test. Tests start from these instead of setting the
 * session's fields. */
#ifndef SUBSCALE_TEST_CONTROL_FIXTURE_H
#define SUBSCALE_TEST_CONTROL_FIXTURE_H
#include "../proto/h2_wire_fixture.h"
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/byte_sink.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include "proto/h2.h"
#include "proto/hpack.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The session receives one frame from the server, in one piece. Returns what
 * control_plaintext returns. */
static inline int control_test_receive(uint8_t type, uint8_t flags, uint32_t sid,
                                       const void *payload, size_t len)
{
    static uint8_t frame[H2_WIRE_HEADER_SIZE + H2_FRAME_SIZE];
    size_t n =
        h2_wire_put(frame, sizeof frame, (struct h2_wire_head){type, flags, sid}, payload, len);
    return control_plaintext(NULL, frame, n);
}
/* The server's response HEADERS on stream sid: :status, then retry-after unless it is NULL. */
static inline int control_test_receive_status(uint32_t sid, uint8_t flags, unsigned status,
                                              const char *retry_after)
{
    uint8_t block[64];
    char text[4];
    CHECK(status >= 100 && status <= 999);
    fmt(text, sizeof text, "%u", status);
    struct hpack_buf out = {.p = block, .cap = sizeof block};
    CHECK(!hpack_encode(&out, ":status", 7, text, 3));
    if (retry_after)
        CHECK(!hpack_encode(&out, "retry-after", 11, retry_after, strlen(retry_after)));
    return control_test_receive(H2_WIRE_HEADERS, flags, sid, block, out.used);
}
/* The server answers stream sid with :status 200, HPACK static table index 8. */
static inline void control_test_receive_ok(uint32_t sid)
{
    static const uint8_t status_200 = 0x80 | 8;
    CHECK(!control_test_receive(H2_WIRE_HEADERS, H2_WIRE_END_HEADERS, sid, &status_200, 1));
}
/* The server's SETTINGS frame changing one setting. */
static inline int control_test_receive_setting(uint16_t id, uint32_t value)
{
    uint8_t payload[6];
    put_be16(payload, id);
    put_be32(payload + 2, value);
    return control_test_receive(H2_WIRE_SETTINGS, 0, 0, payload, sizeof payload);
}
/* The server credits the session's send window on stream sid, or the connection's when sid
 * is 0, with increment bytes. */
static inline int control_test_receive_credit(uint32_t sid, uint32_t increment)
{
    uint8_t payload[4];
    put_be32(payload, increment);
    return control_test_receive(H2_WIRE_WINDOW_UPDATE, 0, sid, payload, sizeof payload);
}

/* The machine, disco and node key; a test may change it between registrations. */
static uint8_t control_test_key[32] = {1};
static uint8_t control_test_memory[128 * 1024];

static inline void control_test_status(void *ctx, const struct control_status *s)
{
    (void)ctx;
    (void)s;
}
/* Registers with control_test_key as the node key. */
static inline int control_test_keys(void *ctx, const struct control_login_attempt *a,
                                    struct control_login_keys *k)
{
    (void)ctx;
    (void)a;
    memcpy(k->node.b, control_test_key, 32);
    return CONTROL_KEYS_SEND;
}
/* Options for control_start on the shared key and memory. */
static inline struct control_opts control_test_opts(const char *url, const char *hostinfo)
{
    return (struct control_opts){.server_url = url,
                                 .machine_key = KEY_AT(struct machine_private, control_test_key),
                                 .disco_pub = KEY_AT(struct disco_public, control_test_key),
                                 .hostinfo_json = hostinfo,
                                 .netmap_mem = control_test_memory,
                                 .netmap_memlen = sizeof control_test_memory};
}
/* control_start on the shared key and memory; the loop is the caller's. */
static inline void control_test_start(const char *url, const char *hostinfo,
                                      const struct control_cb *cb)
{
    const struct control_opts o = control_test_opts(url, hostinfo);
    CHECK(control_start(&o, cb, NULL) == 0);
}
static inline int control_test_discard(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    (void)p;
    (void)n;
    return 0;
}
/* The session once Noise is up and the server's SETTINGS (without an EarlyNoise preamble)
 * have arrived, giving each new stream initial_window bytes of credit, with its frames going
 * to write instead of Noise. The step the session schedules is the test's to take: the work
 * timer is stopped. */
static inline void control_test_session_window(byte_sink_fn *write, uint32_t initial_window)
{
    control_test_reach_upgrade();
    CHECK(!control_start_h2(write));
    CHECK(!control_test_receive_setting(H2_WIRE_SETTINGS_INITIAL_WINDOW_SIZE, initial_window));
    control_unschedule();
}
/* The session as control_test_session_window leaves it, with the default stream credit. */
static inline void control_test_session(byte_sink_fn *write)
{
    control_test_session_window(write, H2_WIRE_DEFAULT_INITIAL_WINDOW);
}
/* SETTINGS can set the initial stream credit only. */
static inline void control_test_session_no_credit(byte_sink_fn *write)
{
    control_test_session_window(write, 0);
    control_h2()->send_window = 0;
}
/* A failed or unfinished connection replaced by a new session, as a reconnect that
 * succeeds at once would leave it, without waiting out the backoff. */
static inline void control_test_reconnect(byte_sink_fn *write)
{
    control_close_connection();
    control_failure_clear();
    control_test_session(write);
}
/* The server answers the registration on stream sid: :status 200, then the RegisterResponse
 * json, which ends the stream. */
static inline void control_test_register_reply(uint32_t sid, const char *json)
{
    control_test_receive_ok(sid);
    CHECK(!control_test_receive(H2_WIRE_DATA, H2_WIRE_END_STREAM, sid, json, strlen(json)));
}
/* After control_login: the session restarts on a new connection whose frames go to write
 * and sends the registration, which the server has not answered. */
static inline void control_test_register(byte_sink_fn *write)
{
    control_work(NULL); /* the restart drops the old connection */
    control_test_reconnect(write);
    control_work(NULL);
    CHECK(control_request_stream(CONTROL_KIND_REGISTER));
}
/* After control_login: the login completed as a server completes it, by accepting the
 * registration. The map poll and a lite update are then in flight on write's connection. */
static inline void control_test_complete_login(byte_sink_fn *write)
{
    control_test_register(write);
    control_test_register_reply(control_request_stream(CONTROL_KIND_REGISTER), "{}");
    control_work(NULL);
    CHECK(control_test_report()->logged_in && !control_failure());
}
/* A fresh loop and a client started on o and logged in, its login's connection closed, with
 * nothing scheduled. */
static inline void control_test_login(const struct control_opts *o, const struct control_cb *cb)
{
    control_shutdown();
    CHECK(loop_init() == 0);
    CHECK(control_start(o, cb, NULL) == 0);
    control_login(0, NULL);
    control_test_complete_login(control_test_discard);
    control_close_connection();
    control_unschedule();
}
/* A fresh loop and a logged-in client on a local URL with an empty Hostinfo. */
static inline void control_test_logged_in(const struct control_cb *cb)
{
    const struct control_opts o = control_test_opts("http://127.0.0.1", "{}");
    control_test_login(&o, cb);
}
/* The connection's socket is fd, with Noise ready on it, for a test that needs the real
 * Noise writes and socket backpressure. Returns its loop registration. */
static inline struct loop_fd *control_test_socket(int fd)
{
    struct loop_fd *io = control_test_adopt_socket(fd);
    CHECK(io);
    return io;
}
/* Fire the armed watchdog and expect the session to back off with an error. */
static inline void control_test_expire_watchdog(void)
{
    loop_drive(0);
    if (control_failure())
        control_work(NULL);
    CHECK(control_phase_current() == CONTROL_PHASE_BACKOFF && control_test_report()->err);
}
/* One MapResponse as the map stream carries it: a length, then a zstd frame of one raw block.
 * The caller supplies room for json plus 14 bytes. */
static inline size_t control_test_map_frame(uint8_t *p, const char *json)
{
    size_t n = strlen(json);
    CHECK(n <= UINT16_MAX);
    size_t block_offset = n < 256 ? 10 : 11;
    put_le32(p, (uint32_t)(n + block_offset - 1));
    memcpy(p + 4, "\x28\xb5\x2f\xfd", 4);
    if (n < 256) {
        p[8] = 0x20;
        p[9] = (uint8_t)n;
    } else {
        p[8] = 0x60;
        p[9] = (uint8_t)(n - 256);
        p[10] = (uint8_t)((n - 256) >> 8);
    }
    uint32_t block = (uint32_t)n * 8 + 1;
    p[block_offset] = (uint8_t)block;
    p[block_offset + 1] = (uint8_t)(block >> 8);
    p[block_offset + 2] = (uint8_t)(block >> 16);
    memcpy(p + block_offset + 3, json, n);
    return n + block_offset + 3;
}
/* The map stream receives one MapResponse, a byte at a time. */
static inline void control_test_feed_map(const char *json)
{
    uint8_t p[512];
    CHECK(strlen(json) <= sizeof p - 14);
    size_t n = control_test_map_frame(p, json);
    for (size_t i = 0; i < n; i++)
        control_map_data(p + i, 1);
}
#endif

/* The control session: register, the streaming map poll and its lite updates,
 * and backoff, over the connection in control_conn.c. Protocol behavior ported from
 * Tailscale control/controlclient and util/backoff.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "control/control.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include "crypto/crypto.h"
#include "netmap/netmap.h"
#include "proto/h2.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include "proto/tls.h"
#include "proto/ts2021.h"
#include "proto/zstd_stream.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* What the session registers for next: nothing (stay as it is), a login that control_login
 * asked for, or the deregistration that control_logout asked for. */
enum control_goal {
    GOAL_NONE,
    GOAL_LOGIN,
    GOAL_LOGOUT
};
/* The session: what ipn asked for, and where the session stands. One client per daemon:
 * control_start zeroes it. */
static struct {
    struct control_cb cb;
    void *ctx;
    struct control_status status;
    struct loop_timer watchdog; /* control_watchdog_set */
    enum control_goal goal;
    int active, paused, restart, map_pending;
    unsigned flags; /* CONTROL_LOGIN_* */
    char authkey[CONTROL_AUTHKEY_MAX], auth_url[CONTROL_AUTH_URL_CAP],
        nl[sizeof "nlpub:" + 64]; /* fmt_key's text, with its NUL */
    uint8_t hostinfo_invalid, login_attempt_started, logout_retried;
} control_session;
/* The last Hostinfo accepted, outside the session's reset. */
static char control_hostinfo_json[CONTROL_HOSTINFO_MAX];
/* The big buffers the parts keep outside their reset state, for the static-memory log line:
 * the map stream's zstd decoder, HTTP/2's, the connection's receive, Noise, socket and TLS
 * buffers, the request body, the Hostinfo, and the NodeKeySignature sent and the one to
 * re-sign. */
enum {
    CONTROL_BUFFER_BYTES = sizeof(struct zstd_stream) + H2_BUFFER_SIZE + CONTROL_RX_CAP +
        TS2021_MAX_MESSAGE + CONTROL_TX_CAP + TLS_BUFFER_SIZE + CONTROL_REQUEST_CAP +
        CONTROL_HOSTINFO_MAX + CONTROL_NKS_MAX + CONTROL_NKS_MAX
};

static void control_notify(void)
{
    control_session.status.auth_url = control_session.auth_url[0] ? control_session.auth_url : NULL;
    control_session.status.changes =
        control_session.status.nm ? control_map_changes() : (struct netmap_changes){0};
    control_session.cb.status(control_session.ctx, &control_session.status);
}
void control_session_disconnected(void)
{
    control_session.map_pending = 0;
    control_session.status.maps_coalesced = 0;
    control_session.status.in_map_poll = 0;
}
void control_report_map(void)
{
    control_session.status.nm = control_netmap();
    control_session.status.in_map_poll = 1;
    control_session.status.err = NULL;
    /* Notify outside protocol dispatch so callbacks can cancel safely. */
    control_session.status.maps_coalesced |= control_session.map_pending != 0;
    control_session.map_pending = 1;
    control_schedule();
}
void control_report_failure(const char *err, int visible)
{
    if (control_session.goal == GOAL_LOGOUT && control_session.logout_retried) {
        control_session.goal = GOAL_NONE;
        control_session.status.logged_in = 0;
    }
    control_session.status.err_user_visible = visible;
    control_session.status.err = err;
    control_notify();
}
int control_retry_logout(int err)
{
    if (control_session.goal != GOAL_LOGOUT || control_session.logout_retried ||
        !control_stream_unprocessed(err))
        return 0;
    control_session.logout_retried = 1;
    control_session.restart = 1;
    control_schedule();
    return 1;
}
static void begin_login_attempt(void)
{
    if (control_session.goal == GOAL_LOGIN && control_session.cb.login_attempt)
        control_session.cb.login_attempt(control_session.ctx);
}
int control_ask_keys(int must_regen, struct control_login_keys *k)
{
    /* Follow-up and regeneration attempts may reuse the connected session. */
    if (!control_session.login_attempt_started)
        begin_login_attempt();
    control_session.login_attempt_started = 0;
    const struct control_login_attempt a = {.flags = control_session.flags,
                                            .logout = control_session.goal == GOAL_LOGOUT,
                                            .followup = control_session.auth_url[0] != 0,
                                            .must_regen = must_regen,
                                            .resign = control_register_reply()->resign,
                                            .resign_len = control_register_reply()->resign_len};
    return control_session.cb.login_keys(control_session.ctx, &a, k);
}
void control_write_registration(struct json_w *w)
{
    json_key_str(w, "NLKey", control_session.nl);
    if (control_session.authkey[0]) {
        json_key(w, "Auth");
        json_obj(w);
        json_key_str(w, "AuthKey", control_session.authkey);
        json_obj_end(w);
    }
    json_key_str(w, "Expiry",
                 control_session.goal == GOAL_LOGOUT ? "1970-01-01T00:02:03Z"
                                                     : "0001-01-01T00:00:00Z");
    json_key_str(w, "Followup", control_session.auth_url);
    if (control_session.flags & CONTROL_LOGIN_EPHEMERAL)
        json_key_bool(w, "Ephemeral", 1);
}
const char *control_hostinfo(void)
{
    return control_hostinfo_json;
}
int control_offer_ping(const struct control_ping *pr)
{
    return control_session.active && control_session.cb.ping &&
        control_session.cb.ping(control_session.ctx, pr);
}
int control_running(void)
{
    return control_session.active;
}
int control_restarting(void)
{
    return control_session.restart;
}
int control_accepting_requests(void)
{
    return control_session.active && control_session.goal != GOAL_LOGOUT;
}
int control_logged_in(void)
{
    return control_session.status.logged_in && control_session.goal != GOAL_LOGOUT;
}
int control_settled(enum control_request_style style)
{
    return control_session.status.logged_in && control_session.goal == GOAL_NONE &&
        !control_session.restart &&
        (!control_session.paused || (UTS_HAS_SERVE && style == CONTROL_REQUEST_FEATURE));
}
const struct control_status *control_test_report(void)
{
    return &control_session.status;
}
void control_watchdog_set(uint64_t ms)
{
    loop_timer_set(&control_session.watchdog, ms);
}
void control_watchdog_stop(void)
{
    loop_timer_stop(&control_session.watchdog);
}
uint64_t control_test_watchdog(void)
{
    return control_session.watchdog.when;
}
static void watchdog(struct loop_timer *t)
{
    const char *why = "map response long-poll timed out!";
    if (t == &control_session.watchdog && control_phase_current() == CONTROL_PHASE_SESSION) {
        if (!h2_settings_seen(control_h2()))
            why = "control HTTP/2 setup timed out";
        else if (control_request_stream(CONTROL_KIND_REGISTER))
            why = "register request: response timed out";
    }
    control_problem(why);
}
/* Act on a complete RegisterResponse. Returns 0 to go on to the map poll, or -1
 * when a failure, logout, repeated auth URL or callback ended this step. */
static int registered(void)
{
    const struct control_register_reply *reply = control_register_reply();
    control_register_forget();
    control_request_ended(CONTROL_KIND_REGISTER);
    if (control_json_feed(NULL, 0) != JSON_DONE) {
        control_problem("register request: invalid JSON response");
        return -1;
    }
    if (reply->error[0]) {
        control_problem_visible(reply->error);
        return -1;
    }
    /* doLoginOrRegen: control wants a new node key, maybe re-signed. ipn decides whether
     * to register again or, the second time, to go on with the keys it has. */
    int accepted = 1;
    const char *url = reply->url;
    if (control_session.goal != GOAL_LOGOUT && (reply->resign_len || reply->expired)) {
        int rc = control_choose_keys(1);
        if (rc < 0)
            return -1;
        if (rc == CONTROL_KEYS_SEND)
            return 0; /* session_step sends it */
        accepted = 0;
        url = "";
    }
    if (control_session.goal == GOAL_LOGOUT) {
        /* controlclient.Direct keeps its authKey for every later registration. */
        crypto_wipe(control_session.authkey, sizeof control_session.authkey);
        control_session.goal = GOAL_NONE;
        control_session.status.logged_in = 0;
        control_session.status.nm = NULL;
        control_session.auth_url[0] = 0;
        control_keys_forget();
        control_close_connection();
        control_session.status.err = NULL;
        control_notify();
        return -1;
    }
    int same = control_session.auth_url[0] && !strcmp(control_session.auth_url, url);
    memcpy(control_session.auth_url, url, strlen(url) + 1);
    if (accepted && control_session.cb.login_accepted)
        control_session.cb.login_accepted(control_session.ctx, control_session.auth_url[0] != 0);
    control_session.status.err = NULL;
    if (control_session.auth_url[0]) {
        control_session.flags = 0;
        control_notify();
        if (same) {
            control_retry_later();
            return -1;
        }
        control_backoff_reset();
    } else {
        control_session.status.logged_in = 1;
        control_session.goal = GOAL_NONE;
        control_backoff_reset();
        control_notify();
    }
    return !control_session.active || control_session.restart ? -1 : 0;
}
/* Once HTTP/2 is up: finish the request body, then register or poll. */
static void session_step(void)
{
    if (control_request_sending()) {
        control_send_body();
        if (control_request_sending() || control_failure())
            return;
    }
    if (control_register_reply()->done && registered())
        return;
    if (control_request_stream(CONTROL_KIND_REGISTER))
        return;
    if (control_session.goal != GOAL_NONE) {
        (void)control_request(CONTROL_KIND_REGISTER);
        return;
    }
    if (control_lite_due())
        (void)control_request(CONTROL_KIND_LITE);
    if (!control_request_stream(CONTROL_KIND_POLL))
        (void)control_request(CONTROL_KIND_POLL);
}
/* All lifetime changes are deferred out of protocol callbacks. */
void control_work(struct loop_timer *t)
{
    (void)t;
    if (!control_session.active)
        return;
    if (control_session.map_pending && !control_session.restart) {
        control_session.map_pending = 0;
        control_notify();
        control_session.status.maps_coalesced = 0;
        if (!control_session.active || control_session.restart)
            return;
    }
    if (control_session.restart) {
        control_lite_stop();
        control_close_connection();
        control_session.restart = 0;
        control_retry_reset();
        if (control_session.paused && control_session.goal != GOAL_LOGOUT) {
            control_notify();
            if (!control_session.active || control_session.restart)
                return;
        }
    }
    if (control_conn_advance())
        return;
    if (control_failure()) {
        control_back_off();
        return;
    }
    if (control_phase_current() == CONTROL_PHASE_BACKOFF)
        control_phase_enter(CONTROL_PHASE_IDLE);
    if (control_session.goal == GOAL_NONE && !control_session.status.logged_in)
        return;
    int paused = control_session.paused && control_session.goal != GOAL_LOGOUT;
    if (paused && !(UTS_HAS_SERVE && control_feature_pending()))
        return;
    if (control_phase_current() == CONTROL_PHASE_IDLE) {
        begin_login_attempt();
        control_session.login_attempt_started = 1;
        if (control_conn_connect())
            control_problem("control hostname lookup failed");
        return;
    }
    if (control_session_up()) {
        if (!paused)
            session_step();
        control_fetch_wake();
    }
}
static size_t hostinfo_length(const char *json)
{
    size_t n = strnlen(json, sizeof control_hostinfo_json);
    if (n >= sizeof control_hostinfo_json || json[strspn(json, " \t\n\r")] != '{' ||
        !json_valid(json, n))
        return 0;
    return n;
}
int control_start(const struct control_opts *o, const struct control_cb *cb, void *ctx)
{
    if (control_session.active || !o || !cb || !cb->status || !cb->login_keys || !o->server_url ||
        !o->machine_key || !o->disco_pub || !o->hostinfo_json || !o->netmap_mem ||
        o->netmap_memlen < 1024)
        return -1;
    memset(&control_session, 0, sizeof control_session);
    control_map_inputs_start(o);
    control_map_start();
    control_retry_start();
    control_lite_start();
    control_session.cb = *cb;
    control_session.ctx = ctx;
    control_map_health_start(cb, ctx);
    control_session.watchdog.cb = watchdog;
    if (control_conn_init(o->server_url, o->machine_key)) {
        control_session.status.err = "invalid login server URL";
        control_notify();
        return -1;
    }
    size_t n = hostinfo_length(o->hostinfo_json);
    if (!n)
        return -1;
    memcpy(control_hostinfo_json, o->hostinfo_json, n + 1);
    static const uint8_t zero[32];
    fmt_key(control_session.nl, "nlpub:", o->nl_pub ? o->nl_pub->b : zero);
    if (!o->keep_netmap)
        control_map_init(o->netmap_mem, o->netmap_memlen);
    control_session.active = 1;
    control_phase_enter(CONTROL_PHASE_IDLE);
    log_printf("control: static memory %u bytes, plus caller netmap %u bytes",
               (unsigned)(sizeof control_session + CONTROL_BUFFER_BYTES),
               (unsigned)o->netmap_memlen);
    return 0;
}
void control_login(int flags, const char *authkey)
{
    if (!control_session.active)
        return;
    size_t len = authkey ? strlen(authkey) : 0;
    if (len >= sizeof control_session.authkey) {
        control_problem("authkey exceeds control buffer");
        return;
    }
    control_ping_reset();
    control_fetch_end_all(CONTROL_FETCH_END_FOR_GOOD);
    if (len)
        memcpy(control_session.authkey, authkey, len);
    crypto_wipe(control_session.authkey + len, sizeof control_session.authkey - len);
    control_keys_forget();
    control_session.flags = (unsigned)flags;
    control_session.auth_url[0] = 0;
    control_session.goal = GOAL_LOGIN;
    control_session.status.logged_in = 0;
    control_session.status.nm = NULL;
    control_backoff_reset();
    control_session.restart = 1;
    control_schedule();
}
void control_logout(void)
{
    if (!control_session.active)
        return;
    control_ping_reset();
    control_fetch_end_all(CONTROL_FETCH_END_FOR_GOOD);
    control_session.goal = GOAL_LOGOUT;
    control_session.logout_retried = 0;
    control_keys_forget();
    control_session.flags = 0;
    control_session.auth_url[0] = 0;
    /* Direct.TryLogout can reuse the Noise connection after Auto pauses its map poll.
     * If it still carries a login or is closing, start on a fresh connection. */
    control_session.restart = !control_session_up() || !h2_accepts_streams(control_h2()) ||
        control_failure() || control_request_stream(CONTROL_KIND_REGISTER) ||
        control_request_sending() || control_cancel_maps();
    control_retry_reset();
    control_session.map_pending = 0;
    control_schedule();
}
void control_set_hostinfo(const char *hostinfo_json)
{
    if (!control_session.active || !hostinfo_json)
        return;
    size_t n = hostinfo_length(hostinfo_json);
    if (!n) {
        if (!control_session.hostinfo_invalid)
            log_printf("control: invalid Hostinfo update; keeping last accepted object");
        control_session.hostinfo_invalid = 1;
        return;
    }
    control_session.hostinfo_invalid = 0;
    if (!strcmp(control_hostinfo_json, hostinfo_json))
        return;
    memcpy(control_hostinfo_json, hostinfo_json, n + 1);
    control_inputs_changed();
}
void control_set_paused(int paused)
{
    if (!control_session.active || control_session.paused == !!paused)
        return;
    control_session.paused = !!paused;
    if (control_session.goal == GOAL_LOGOUT)
        return;
    control_session.restart = 1;
    control_backoff_reset();
    control_schedule();
}
void control_shutdown(void)
{
    if (!control_session.active)
        return;
    control_ping_reset();
    control_lite_stop();
    control_map_stop();
    control_close_connection();
    control_fetch_end_all(CONTROL_FETCH_END_FOR_GOOD);
    control_unschedule();
    control_session.active = 0;
    control_phase_enter(CONTROL_PHASE_OFF);
    crypto_wipe(control_session.authkey, sizeof control_session.authkey);
    control_keys_forget();
}

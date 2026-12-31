/* Build and send registration, streaming map and lite requests.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/key.h"
#include "base/pages.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "crypto/crypto.h"
#include "metrics/metrics.h"
#include "proto/h2.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The keys of the next registration and of map requests, as the text the requests carry,
 * and the NodeKeySignature, nks_len bytes of nks. ready: chosen for the next registration
 * already. */
static struct {
    char node[KEY_NODE_TEXT_MAX], old_node[KEY_NODE_TEXT_MAX];
    uint8_t nks[CONTROL_NKS_MAX];
    size_t nks_len;
    int ready;
} control_keys;
/* Requests in flight: the stream of each kind (0 for none), and the request body still being
 * sent, on body_sid. */
static struct {
    uint32_t sid[CONTROL_KIND_LITE + 1], body_sid;
    size_t body_left, body_off;
} control_req;
/* The request being sent, outside control_req so its reset leaves these pages untouched. */
static _Alignas(CONTROL_REQUEST_PAGE) char control_request_body[CONTROL_REQUEST_CAP];
/* Wipe the body's unsent bytes and give its pages back to Linux. */
static void body_release(size_t off, size_t len)
{
    crypto_wipe(control_request_body + off, len);
    (void)pages_discard(control_request_body, sizeof control_request_body);
}

uint32_t control_request_stream(enum control_request_kind kind)
{
    return control_req.sid[kind];
}
void control_request_ended(enum control_request_kind kind)
{
    if (kind != CONTROL_KIND_REGISTER && control_req.sid[kind])
        metric_change(MAP_REQUEST_ACTIVE, -1);
    control_req.sid[kind] = 0;
}
int control_request_sending(void)
{
    return control_req.body_sid != 0;
}
/* Resume only on socket readiness or new h2 credit; never queue an entire body. */
void control_send_body(void)
{
    while (control_req.body_sid && control_conn_has_room()) {
        char *body = control_request_body + control_req.body_off;
        int sent = h2_send_data(control_h2(), control_req.body_sid, (const uint8_t *)body,
                                control_req.body_left, CONTROL_H2_DATA_MAX, 1);
        if (sent < 0) {
            control_problem("control request write failed");
            return;
        }
        if (!sent)
            return;
        crypto_wipe(body, (size_t)sent);
        control_req.body_off += (size_t)sent;
        control_req.body_left -= (size_t)sent;
        if (!control_req.body_left) {
            control_req.body_sid = 0;
            body_release(0, 0);
        }
    }
}
/* Asks ipn for the next registration's keys, as Direct.doLogin chooses them; must_regen
 * when control answered the last one with NodeKeyExpired or a NodeKeySignature to re-sign.
 * Returns CONTROL_KEYS_SEND or _DONE, or -1 after recording the failure. */
int control_choose_keys(int must_regen)
{
    struct control_login_keys k = {.nks = control_keys.nks, .nks_cap = sizeof control_keys.nks};
    int rc = control_ask_keys(must_regen, &k);
    if (rc == CONTROL_KEYS_FAIL) {
        control_problem(k.err);
        return -1;
    }
    control_lite_forget_sent();
    key_node_text(control_keys.node, &k.node);
    key_node_text(control_keys.old_node, &k.old);
    control_keys.nks_len = rc == CONTROL_KEYS_SEND && k.nks_len <= k.nks_cap ? k.nks_len : 0;
    control_keys.ready = rc == CONTROL_KEYS_SEND;
    return rc;
}

void control_keys_forget(void)
{
    control_keys.ready = 0;
    control_keys.nks_len = 0;
}

/* Whether key, a key_node_text, holds a key: not empty and not all zeros. */
static int node_key_set(const char *key)
{
    const char *hex = key + sizeof "nodekey:" - 1;
    return key[0] && hex[strspn(hex, "0")] != 0;
}

int control_open_request(const char *method, const char *path, const char *authority,
                         const char *scheme, enum control_request_style style, size_t len)
{
    const char *headers[7] = {":scheme", scheme};
    size_t n = 2;
    if (style == CONTROL_REQUEST_REGISTER && node_key_set(control_keys.old_node)) {
        headers[n++] = "ts-lb";
        headers[n++] = control_keys.old_node;
    }
    if (style != CONTROL_REQUEST_RAW && (!UTS_HAS_SERVE || style != CONTROL_REQUEST_FEATURE) &&
        node_key_set(control_keys.node)) {
        headers[n++] = "ts-lb";
        headers[n++] = control_keys.node;
    }
    if (style == CONTROL_REQUEST_JSON) {
        headers[n++] = "content-type";
        headers[n++] = "application/json";
    }
    headers[n] = NULL;
    const struct h2_request r = {method, path, authority, headers, NULL, len};
    return h2_request(control_h2(), &r);
}

void control_requests_disconnected(void)
{
    metric_gauge(MAP_REQUEST_ACTIVE, 0);
    control_lite_disconnected();
    body_release(control_req.body_off, control_req.body_left);
    memset(&control_req, 0, sizeof control_req);
    control_register_forget();
}
int control_cancel_maps(void)
{
    for (enum control_request_kind kind = CONTROL_KIND_POLL; kind <= CONTROL_KIND_LITE; kind++) {
        uint32_t sid = control_request_stream(kind);
        control_request_ended(kind);
        if (sid && h2_cancel(control_h2(), sid))
            return -1;
    }
    control_watchdog_stop();
    control_lite_disconnected();
    control_lite_stop();
    control_map_disconnected();
    return 0;
}
/* RegisterRequest's fields, or MapRequest's for a poll or a lite update: those after Version
 * and NodeKey and before Hostinfo. */
static void write_body(enum control_request_kind kind, struct json_w *w)
{
    if (kind == CONTROL_KIND_REGISTER) {
        json_key_str(w, "OldNodeKey", control_keys.old_node);
        control_write_registration(w);
        json_key(w, "NodeKeySignature");
        if (control_keys.nks_len)
            json_base64(w, control_keys.nks, control_keys.nks_len, JSON_BASE64_STD);
        else
            json_null(w);
        return;
    }
    control_write_map_inputs(w);
    if (control_maps_compressed())
        json_key_str(w, "Compress", "zstd");
    json_key_bool(w, "KeepAlive", 1);
    json_key_bool(w, kind == CONTROL_KIND_LITE ? "OmitPeers" : "Stream", 1);
}
/* The request's stream sid opened: note it and start what waits on its reply. */
static void opened(enum control_request_kind kind, uint32_t sid)
{
    if (kind != CONTROL_KIND_REGISTER) {
        metric_inc(MAP_REQUEST);
        metric_inc(MAP_REQUEST_ACTIVE);
    }
    switch (kind) {
    case CONTROL_KIND_REGISTER:
        control_req.sid[CONTROL_KIND_REGISTER] = sid;
        /* The reference's auth context has no deadline for the response. */
        control_watchdog_set(CONTROL_WATCHDOG_MS);
        break;
    case CONTROL_KIND_LITE:
        metric_inc(MAP_REQUEST_LITE);
        control_req.sid[CONTROL_KIND_LITE] = sid;
        control_lite_sent();
        break;
    case CONTROL_KIND_POLL:
        metric_inc(MAP_REQUEST_POLL);
        control_map_poll_started();
        control_req.sid[CONTROL_KIND_POLL] = sid;
        control_watchdog_set(CONTROL_WATCHDOG_MS);
        break;
    }
}
int control_request(enum control_request_kind kind)
{
    int registration = kind == CONTROL_KIND_REGISTER;
    /* Retry after EPOLLOUT; reserve a complete Noise record before HEADERS. */
    if (control_req.body_sid || !control_conn_has_room())
        return -1;
    if (registration && !control_keys.ready && control_choose_keys(0) != CONTROL_KEYS_SEND)
        return -1;
    control_keys.ready = 0;
    struct json_w w;
    json_w_init(&w, control_request_body, sizeof control_request_body);
    json_obj(&w);
    json_key_u64(&w, "Version", TS_CAP_VERSION_NUM);
    json_key_str(&w, "NodeKey", control_keys.node);
    write_body(kind, &w);
    json_key(&w, "Hostinfo");
    json_raw(&w, control_hostinfo(), strlen(control_hostinfo()));
    json_obj_end(&w);
    int sid = -1;
    if (!w.overflow) {
        if (registration)
            control_register_begin();
        sid = control_open_request(
            "POST", registration ? "/machine/register" : "/machine/map", control_conn_authority(),
            "https", registration ? CONTROL_REQUEST_REGISTER : CONTROL_REQUEST_MAP, w.len);
    }
    if (sid < 0) {
        body_release(0, w.len);
        if (w.overflow)
            control_problem("control request exceeds its buffer");
        else if (!h2_accepts_streams(control_h2()))
            control_problem("control request write failed");
        return -1;
    }
    opened(kind, (uint32_t)sid);
    control_req.body_sid = (uint32_t)sid;
    control_req.body_left = w.len;
    control_req.body_off = 0;
    control_send_body();
    return control_failure() ? -1 : 0;
}

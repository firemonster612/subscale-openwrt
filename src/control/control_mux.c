/* HTTP/2 over Noise for the session, after the optional EarlyNoise preamble, and the /key
 * fetch's HTTP/2 over TLS. Protocol behavior ported from Tailscale control/controlclient.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/byte_sink.h"
#include "control/control_internal.h"
#include "proto/ctrlconn.h"
#include "proto/h2.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>

/* HTTP/2 over Noise, after the optional EarlyNoise preamble; the connection runs it for the
 * /key fetch over TLS and drops it on close. */
static struct {
    struct h2_conn h2;
    struct ctrlconn_early early;
    int ready;
} control_mux;
/* HTTP/2's buffer, outside control_mux so a disconnect leaves its pages untouched. */
static uint8_t control_mux_buf[H2_BUFFER_SIZE];

struct h2_conn *control_h2(void)
{
    return &control_mux.h2;
}
int control_h2_init(const struct h2_cb *cb)
{
    return h2_init(&control_mux.h2, cb, NULL, control_mux_buf, sizeof control_mux_buf);
}
int control_h2_started(void)
{
    return control_mux.ready;
}

int control_start_h2(byte_sink_fn *write)
{
    if (control_mux.ready)
        return 0;
    control_mux.ready = 1;
    control_json_ignore();
    control_phase_enter(CONTROL_PHASE_SESSION);
    struct h2_cb cb = control_callbacks;
    cb.write = write;
    if (control_h2_init(&cb))
        return -1;
    control_schedule();
    return 0;
}
int control_session_up(void)
{
    return control_phase_current() == CONTROL_PHASE_SESSION && control_mux.early.done &&
        h2_settings_seen(&control_mux.h2);
}
void control_mux_disconnected(void)
{
    control_mux.ready = 0;
    control_mux.early = (struct ctrlconn_early){0};
}
static int early_payload(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    int rc = control_json_feed(p, n);
    return n ? rc < 0 : rc != JSON_DONE;
}
static int early_frames(void *ctx, const uint8_t *p, size_t n)
{
    return h2_feed(ctx, p, n);
}
int control_plaintext(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (control_start_h2(control_noise_write))
        return -1;
    int settings_seen = h2_settings_seen(&control_mux.h2);
    int rc =
        ctrlconn_early_feed(&control_mux.early, p, n, early_payload, early_frames, &control_mux.h2);
    if (!settings_seen && h2_settings_seen(&control_mux.h2))
        control_watchdog_stop();
    return rc;
}

/* The /key fetch: the server's Noise key over HTTP/1.1 or HTTP/2, on the connection's
 * transport. Protocol behavior ported from Tailscale control/controlhttp.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/key.h"
#include "control/control_internal.h"
#include "proto/ctrlconn.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

/* The fetch in progress: the parsed key, the HTTP/1.1 response, whether it runs over HTTP/2,
 * and the response status. */
static struct {
    struct ctrlconn_key key;
    struct http1 http;
    int h2, status;
} control_key;

static int key_body(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    return ctrlconn_key_feed(&control_key.key, p, n) < 0 ? -1 : 0;
}
static void key_headers(void *ctx, uint32_t sid, int status, const struct h2_field *field)
{
    (void)ctx;
    (void)sid;
    (void)field;
    control_key.status = status;
}
static void key_data(void *ctx, uint32_t sid, const uint8_t *p, size_t n)
{
    if (key_body(ctx, p, n))
        control_problem("control key response failed");
    h2_consumed(control_h2(), sid, n);
}
static void key_end(void *ctx, uint32_t sid, int err)
{
    (void)ctx;
    (void)sid;
    if (err || control_key.status != 200 ||
        ctrlconn_key_feed(&control_key.key, NULL, 0) != JSON_DONE)
        control_problem("control key response failed");
    else
        control_phase_enter(CONTROL_PHASE_KEY_DONE);
    control_schedule();
}
int control_key_request(const char *authority, int h2)
{
    control_phase_enter(CONTROL_PHASE_KEY);
    ctrlconn_key_init(&control_key.key);
    control_key.h2 = h2;
    if (h2) {
        static const struct h2_cb cb = {control_conn_write, key_headers, key_data, key_end};
        control_key.status = 0;
        if (control_h2_init(&cb))
            return -1;
        return ctrlconn_key_h2_request(control_h2(), authority, TS_CAP_VERSION_NUM);
    }
    http1_init(&control_key.http, NULL, key_body, NULL);
    return ctrlconn_key_request(authority, TS_CAP_VERSION_NUM, control_head_write, NULL);
}
int control_key_feed(const uint8_t *p, size_t n)
{
    if (control_key.h2)
        return h2_feed(control_h2(), p, n);
    size_t used;
    int rc = http1_feed(&control_key.http, p, n, &used);
    if (rc == HTTP1_DONE) {
        control_key.status = (int)control_key.http.status;
        key_end(NULL, 0, 0);
        return control_failure() ? -1 : 0;
    }
    return rc < 0 || rc == HTTP1_UPGRADE ? -1 : 0;
}
const struct machine_public *control_key_server(void)
{
    return &control_key.key.key;
}

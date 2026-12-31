/* Decode /key and run HTTP/2 on the winning Noise path for /machine/whoami. */
#include "base/byte_sink.h"
#include "base/fmt.h"
#include "base/key.h"
#include "control/control_probe.h"
#include "control/control_probe_internal.h"
#include "proto/ctrlconn.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/json.h"
#include "proto/ts2021.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct {
    struct control_probe_result *result;
    struct h2_conn h2;
    struct http1 http;
    struct ctrlconn_key key;
    struct ctrlconn_early early;
    struct json_parser early_json;
    int using_h2, fetching_key, done;
    uint8_t frames[H2_BUFFER_SIZE], noise_tx[TS2021_MAX_MESSAGE], body[CONTROL_PROBE_BODY_MAX];
} probe_response;

void control_probe_response_init(struct control_probe_result *result)
{
    *result = (struct control_probe_result){0};
    probe_response.result = result;
    probe_response.using_h2 = probe_response.fetching_key = probe_response.done = 0;
    probe_response.early = (struct ctrlconn_early){0};
}
int control_probe_response_done(void)
{
    return probe_response.done;
}
static void key_error(int rc)
{
    struct control_probe_result *result = probe_response.result;
    result->invalid_key = 1;
    if (rc == JSON_INVALID)
        json_go_error(&probe_response.key.json, result->error, sizeof result->error);
    else
        fmt_copy(result->error, sizeof result->error, "invalid control public key");
}
static int response_body(void *ctx, const uint8_t *bytes, size_t n)
{
    (void)ctx;
    struct control_probe_result *result = probe_response.result;
    if (result->status != 200)
        return 0;
    if (probe_response.fetching_key) {
        int rc = ctrlconn_key_feed(&probe_response.key, bytes, n);
        if (rc < 0)
            key_error(rc);
        return 0;
    }
    if (n > sizeof probe_response.body - result->body_len) {
        fmt_copy(result->error, sizeof result->error, "response body too large");
        return -1;
    }
    memcpy(probe_response.body + result->body_len, bytes, n);
    result->body_len += n;
    return 0;
}
static void status_line(void *ctx, const char *status)
{
    (void)ctx;
    struct control_probe_result *result = probe_response.result;
    result->status = probe_response.http.status;
    fmt_copy(result->status_text, sizeof result->status_text, status);
}
static void headers(void *ctx, uint32_t stream, int status, const struct h2_field *field)
{
    (void)ctx;
    (void)stream;
    (void)field;
    if (status < 200)
        return;
    struct control_probe_result *result = probe_response.result;
    result->status = (unsigned)status;
    fmt(result->status_text, sizeof result->status_text, "%u %s", result->status,
        http1_reason(result->status));
}
static void data(void *ctx, uint32_t stream, const uint8_t *bytes, size_t n)
{
    response_body(ctx, bytes, n);
    h2_consumed(&probe_response.h2, stream, n);
}
static void end(void *ctx, uint32_t stream, int error)
{
    (void)ctx;
    (void)stream;
    if (error && !probe_response.result->error[0])
        fmt_copy(probe_response.result->error, sizeof probe_response.result->error,
                 "HTTP/2 stream closed");
    probe_response.done = 1;
}
static int noise_write(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    return ts2021_write(&p->noise.transport, bytes, n, probe_response.noise_tx,
                        control_probe_path_write, p);
}
static int start_h2(struct probe_path *p, byte_sink_fn *write)
{
    const struct h2_cb callbacks = {write, headers, data, end};
    probe_response.using_h2 = 1;
    return h2_init(&probe_response.h2, &callbacks, p, probe_response.frames,
                   sizeof probe_response.frames);
}
int control_probe_begin_key(struct probe_path *p, int h2)
{
    probe_response.fetching_key = 1;
    ctrlconn_key_init(&probe_response.key);
    const char *authority = p->probe->url.authority;
    if (h2)
        return start_h2(p, control_probe_path_write) ||
            ctrlconn_key_h2_request(&probe_response.h2, authority, p->probe->version) < 0;
    http1_init(&probe_response.http, NULL, response_body, p);
    probe_response.http.status_line = status_line;
    return ctrlconn_key_request(authority, p->probe->version, control_probe_path_write, p);
}
int control_probe_response_feed(void *ctx, const uint8_t *bytes, size_t n)
{
    (void)ctx;
    if (probe_response.done)
        return 0;
    if (probe_response.using_h2)
        return n ? h2_feed(&probe_response.h2, bytes, n) : -1;
    size_t used;
    int rc = http1_feed(&probe_response.http, bytes, n, &used);
    probe_response.done = rc == HTTP1_DONE;
    return rc < 0 || rc == HTTP1_UPGRADE ? -1 : 0;
}
int control_probe_response_key(struct machine_public *key)
{
    struct control_probe_result *result = probe_response.result;
    if (!probe_response.done || result->status != 200 || result->error[0])
        return -1;
    int rc = ctrlconn_key_feed(&probe_response.key, NULL, 0);
    if (rc != JSON_DONE) {
        key_error(rc);
        return -1;
    }
    *key = probe_response.key.key;
    return 0;
}
int control_probe_begin_whoami(struct probe_path *p)
{
    json_init(&probe_response.early_json, NULL, 0, NULL, NULL);
    if (start_h2(p, noise_write))
        return -1;
    probe_response.result->body = probe_response.body;
    const char *const headers[] = {":scheme", "https", NULL};
    const struct h2_request request = {.method = "GET",
                                       .path = "/machine/whoami",
                                       .authority = p->probe->url.authority,
                                       .headers = headers};
    return h2_request_first(&probe_response.h2, &request, 512) < 0 ? -1 : 0;
}
static int early_payload(void *ctx, const uint8_t *bytes, size_t n)
{
    (void)ctx;
    int rc = json_feed(&probe_response.early_json, bytes, n);
    return n ? rc < 0 : rc != JSON_DONE;
}
int control_probe_whoami_feed(void *ctx, const uint8_t *bytes, size_t n)
{
    struct probe_path *p = ctx;
    if (control_probe_path_won(p))
        return -1;
    return ctrlconn_early_feed(&probe_response.early, bytes, n, early_payload,
                               control_probe_response_feed, p);
}

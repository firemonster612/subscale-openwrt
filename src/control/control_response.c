/* The session's HTTP/2 responses: status and Retry-After, RegisterResponse fields, and
 * dispatch of each stream's data to registration, the map stream (control_map.c) or a
 * fetch slot. Protocol behavior ported from Tailscale control/controlclient.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/ascii.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/random.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "proto/h2.h"
#include "proto/http_date.h"
#include "proto/http_retry.h"
#include "proto/json.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

/* The RegisterResponse member whose value the parser reads next. */
enum control_reg_field {
    REG_NONE,
    REG_AUTH_URL,
    REG_ERROR,
    REG_NODE_KEY_EXPIRED,
    REG_MACHINE_AUTHORIZED,
    REG_NODE_KEY_SIGNATURE,
    REG_FIELDS
};
/* The registration in flight: the reply the session reads, and the parser's progress
 * through RegisterResponse or an error body. */
static struct {
    struct control_register_reply reply;
    enum control_reg_field field;
    uint16_t http_status, retry_len, error_len, error_end;
} control_reg;

/* The one JSON parser, for the EarlyNoise preamble (control.c) and then RegisterResponse, with
 * its scratch, which also holds a registration's Retry-After. Fits a
 * RegisterResponse.NodeKeySignature of CONTROL_NKS_MAX bytes in base64. */
static struct {
    struct json_parser parser;
    char scratch[(CONTROL_NKS_MAX + 2) / 3 * 4 + 64];
} control_json;

static int ignore_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    (void)t;
    (void)s;
    (void)n;
    (void)truncated;
    return 0;
}
void control_json_ignore(void)
{
    json_init(&control_json.parser, control_json.scratch, sizeof control_json.scratch, ignore_token,
              NULL);
}
int control_json_feed(const uint8_t *p, size_t n)
{
    return json_feed(&control_json.parser, p, n);
}

static const char *const reg_names[REG_FIELDS] = {
    [REG_AUTH_URL] = "AuthURL",
    [REG_ERROR] = "Error",
    [REG_NODE_KEY_EXPIRED] = "NodeKeyExpired",
    [REG_MACHINE_AUTHORIZED] = "MachineAuthorized",
    [REG_NODE_KEY_SIGNATURE] = "NodeKeySignature",
};
static int reg_string(enum json_tok t, const char *s, size_t n, int truncated, char *out,
                      size_t cap)
{
    if (t != JSON_STR || truncated || n >= cap || memchr(s, 0, n))
        return -1;
    memcpy(out, s, n);
    out[n] = 0;
    return 0;
}
static int reg_bool(enum json_tok t, int *out)
{
    if (t != JSON_TRUE && t != JSON_FALSE)
        return -1;
    *out = t == JSON_TRUE;
    return 0;
}
static int reg_token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    (void)ctx;
    if (t == JSON_KEY && control_json.parser.depth == 1) {
        control_reg.field = REG_NONE;
        for (unsigned f = REG_AUTH_URL; f < REG_FIELDS; f++)
            if (!truncated && strlen(reg_names[f]) == n && !memcmp(reg_names[f], s, n))
                control_reg.field = (enum control_reg_field)f;
        return 0;
    }
    enum control_reg_field field = control_reg.field;
    control_reg.field = REG_NONE;
    switch (field) {
    case REG_AUTH_URL:
        return reg_string(t, s, n, truncated, control_reg.reply.url, sizeof control_reg.reply.url);
    case REG_ERROR:
        return reg_string(t, s, n, truncated, control_reg.reply.error,
                          sizeof control_reg.reply.error);
    case REG_NODE_KEY_EXPIRED:
        return reg_bool(t, &control_reg.reply.expired);
    case REG_MACHINE_AUTHORIZED: { /* a bool; the reference only logs it */
        int unread;
        return reg_bool(t, &unread);
    }
    case REG_NODE_KEY_SIGNATURE: /* a []byte: base64, or null */
        control_reg.reply.resign_len = 0;
        if (t == JSON_NULL)
            return 0;
        if (t != JSON_STR || truncated)
            return -1;
        return base64_decode(control_reg.reply.resign, sizeof control_reg.reply.resign, s, n,
                             &control_reg.reply.resign_len);
    case REG_NONE:
    case REG_FIELDS:
        break;
    }
    return 0;
}
const struct control_register_reply *control_register_reply(void)
{
    return &control_reg.reply;
}
void control_register_begin(void)
{
    control_reg.reply.url[0] = control_reg.reply.error[0] = 0;
    control_reg.reply.expired = 0;
    control_reg.http_status = control_reg.retry_len = 0;
    control_reg.error_len = control_reg.error_end = 0;
    control_reg.reply.resign_len = 0;
    control_reg.field = REG_NONE;
    json_init(&control_json.parser, control_json.scratch, sizeof control_json.scratch, reg_token,
              NULL);
}
void control_register_forget(void)
{
    control_reg.reply.done = 0;
}
/* Retry-After accepts seconds or an IMF-fixdate. Convert UTC without locale APIs. */
static uint64_t retry_delay(const char *s, size_t n)
{
    struct timespec now = loop_wall_clock();
    uint64_t delay = http_retry_after(s, n, (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
    if (!delay || delay > 3600000)
        return 0;
    return delay > 300000 ? 300000 : delay;
}
/* The reference's 5 to 10 s wait after a 429 without a usable Retry-After. */
static int64_t retry_default_ns(void)
{
    uint64_t r;
    random_bytes(&r, sizeof r);
    return INT64_C(5000000000) + (int64_t)(r % UINT64_C(5000000000));
}
static uint64_t retry_default(void)
{
    return (uint64_t)retry_default_ns() / 1000000;
}

/* Direct.parseRateLimitError gives registration the full duration, up to one hour. */
static int64_t register_retry_duration(void)
{
    const int64_t second = 1000000000;
    const char *text = control_json.scratch;
    size_t n = control_reg.retry_len;
    if (n && n < sizeof control_json.scratch) {
        size_t plus = text[0] == '+';
        uint64_t seconds;
        int64_t date;
        if (!parse_u64(text + plus, n - plus, 10, &seconds) && seconds && seconds <= 3600)
            return (int64_t)seconds * second;
        if (!http_date_parse(text, n, &date)) {
            struct timespec now = loop_wall_clock();
            int64_t seconds_left = date - now.tv_sec;
            if (seconds_left > 0 && seconds_left <= 3600)
                return seconds_left * second - now.tv_nsec;
        }
    }
    return retry_default_ns();
}

static int error_space(uint8_t c)
{
    return ascii_is_space(c);
}

static void register_error_data(const uint8_t *p, size_t n)
{
    enum {
        ERROR_BODY_MAX = 200
    };
    size_t start = control_reg.error_len;
    while (!start && n && error_space(*p)) {
        p++;
        n--;
    }
    size_t room = ERROR_BODY_MAX - start;
    size_t copy = n < room ? n : room;
    memcpy(control_reg.reply.error + start, p, copy);
    control_reg.error_len += (uint16_t)copy;
    while (n && error_space(p[n - 1]))
        n--;
    if (n)
        control_reg.error_end = (uint16_t)(start + (n < room ? n : room));
}

static void register_error_end(void)
{
    unsigned status = control_reg.http_status;
    if (status == 429 || (status == 503 && control_reg.retry_len)) {
        int64_t delay = register_retry_duration();
        char duration[FMT_DURATION_MAX];
        fmt_duration(duration, sizeof duration, delay);
        control_set_server_wait((uint64_t)(delay + 999999) / 1000000);
        fmt(control_problem_message(), CONTROL_PROBLEM_MAX,
            "node registration rate limited; will retry after %s", duration);
        control_problem_visible(control_problem_message());
    } else {
        fmt(control_problem_message(), CONTROL_PROBLEM_MAX, "register request: http %u: %.*s",
            status, (int)control_reg.error_end, control_reg.reply.error);
        control_problem(control_problem_message());
    }
}
void control_headers(void *ctx, uint32_t sid, int status, const struct h2_field *field)
{
    (void)ctx;
    if (control_fetch_headers(sid, status))
        return;
    int has_retry_after = (status == 429 || status == 503) && field->name_len == 11 &&
        !memcmp(field->name, LIT("retry-after"));
    if (sid == control_request_stream(CONTROL_KIND_REGISTER)) {
        if (status > 200)
            control_reg.http_status = (uint16_t)status;
        if (has_retry_after && field->value_len && !control_reg.retry_len) {
            size_t n = field->value_len < sizeof control_json.scratch ? field->value_len
                                                                      : sizeof control_json.scratch;
            control_reg.retry_len = (uint16_t)n;
            memcpy(control_json.scratch, field->value, n);
        }
        return;
    }
    if (sid == control_request_stream(CONTROL_KIND_LITE) && status == 429) {
        uint64_t wait = has_retry_after ? retry_delay(field->value, field->value_len)
                                        : control_lite_retry_after();
        control_lite_rate_limited(wait ? wait : retry_default());
        return;
    }
    if (sid == control_request_stream(CONTROL_KIND_LITE) && status == 200)
        control_lite_reply_started();
    if (status == 429 && !control_server_wait())
        control_set_server_wait(retry_default());
    if (has_retry_after) {
        uint64_t wait = retry_delay(field->value, field->value_len);
        control_set_server_wait(wait ? wait : retry_default());
    }
    if (status >= 200 && status != 200) {
        fmt(control_problem_message(), CONTROL_PROBLEM_MAX, "initial fetch failed: http %d",
            status);
        control_problem(control_problem_message());
    }
}
static void data(void *ctx, uint32_t sid, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (!control_fetch_data(sid, p, n) && !control_failure()) {
        if (sid == control_request_stream(CONTROL_KIND_REGISTER)) {
            if (control_reg.http_status)
                register_error_data(p, n);
            else if (control_json_feed(p, n) < 0)
                control_problem("register request: invalid JSON response");
        }
        if (sid == control_request_stream(CONTROL_KIND_POLL))
            control_map_data(p, n);
    }
    h2_consumed(control_h2(), sid, n);
}
void control_end(void *ctx, uint32_t sid, int err)
{
    (void)ctx;
    if (control_fetch_end(sid, err))
        return;
    if (sid != control_request_stream(CONTROL_KIND_REGISTER) &&
        sid != control_request_stream(CONTROL_KIND_POLL) &&
        sid != control_request_stream(CONTROL_KIND_LITE))
        return;
    if (err) {
        if (sid == control_request_stream(CONTROL_KIND_REGISTER) && control_retry_logout(err))
            return;
        control_problem("control HTTP/2 stream closed");
        return;
    }
    if (sid == control_request_stream(CONTROL_KIND_REGISTER)) {
        control_watchdog_stop();
        if (control_reg.http_status) {
            register_error_end();
            return;
        }
        control_reg.reply.done = 1;
        control_schedule();
    }
    if (sid == control_request_stream(CONTROL_KIND_POLL))
        control_problem("PollNetMap: EOF");
    if (sid == control_request_stream(CONTROL_KIND_LITE))
        control_lite_ended();
}
const struct h2_cb control_callbacks = {
    .headers = control_headers, .data = data, .end = control_end};

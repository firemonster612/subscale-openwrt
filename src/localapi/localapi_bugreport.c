/* Bugreport markers, information lines, and a doctor run for each --diagnose request.
 * After ipn/localapi, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "localapi/localapi_bugreport.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/flag.h"
#include "base/flag_env.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/random.h"
#include "base/url.h"
#include "doctor/doctor.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_tka.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "logtail/logtail.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "os/hostinfo.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* A marker's bytes, NUL included: "BUG-" and the log ID, a timestamp and a random suffix. */
enum {
    LOCALAPI_BUG_MARKER_MAX = 160
};
static void marker(char out[LOCALAPI_BUG_MARKER_MAX])
{
    if (flag_env_no_logs_no_support()) {
        fmt(out, LOCALAPI_BUG_MARKER_MAX,
            "BUG-NO-LOGS-NO-SUPPORT-this-node-has-had-its-logging-disabled");
        return;
    }
    uint8_t random[8];
    random_bytes(random, sizeof random);
    char suffix[17], timestamp[40], numeric[24];
    hex_encode(suffix, random, 8);
    fmt_time(timestamp, sizeof timestamp, time(NULL), 0, 0);
    size_t n = 0;
    for (size_t i = 0; timestamp[i]; i++)
        if (ascii_is_digit(timestamp[i]) || timestamp[i] == 'Z')
            numeric[n++] = timestamp[i];
    numeric[n] = 0;
    fmt(out, LOCALAPI_BUG_MARKER_MAX, "BUG-%s-%s-%s", logtail_public_id(), numeric, suffix);
}
static void log_hostinfo(void)
{
    char out[LOG_LINE_MAX];
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    hostinfo_write(&w);
    if (!w.overflow) {
        out[w.len] = 0;
        log_printf("user bugreport hostinfo: %s", out);
    }
}
/* The self node and the netmap's keys, as %q of their String forms. */
static void log_node(void)
{
    const struct netmap *m = ipn_netmap();
    if (!m) {
        log_printf("user bugreport netmap: no active netmap");
        return;
    }
    const struct nm_node *self = netmap_self(m);
    char stable[600], expiry[48], machine[70], node[73];
    struct machine_public key;
    if (self) {
        const struct gotime *t = &self->key_expiry;
        flag_quote(stable, sizeof stable, netmap_string(m, self->stable_id));
        fmt_time(expiry, sizeof expiry, t->sec - GO_UNIX_OFFSET, 0, t->offset);
        log_printf("user bugreport node info: nodeid=\"nodeid:%lld\" stableid=%s expiry=\"%s\"",
                   (long long)self->id, stable, expiry);
    }
    ipn_machine_public(&key);
    key_machine_text(machine, &key);
    fmt_key(node, "nodekey:", self ? netmap_node_key(self)->b : (const uint8_t[32]){0});
    log_printf("user bugreport public keys: machine=\"%s\" node=\"%s\"", machine, node);
}
/* envknob.LogCurrent: the set knobs, sorted, of those this daemon reads. The reference
 * lists every one of its knobs it has read; TS_DEBUG_LOG_RATE=all is how this daemon
 * always behaves, since it does not rate-limit log formats. */
static void log_knobs(void)
{
    static const char *const knobs[] = {"TS_ALLOW_ADMIN_CONSOLE_REMOTE_UPDATE",
                                        "TS_DEBUG_ACME_DIRECTORY_URL",
                                        "TS_DEBUG_ACME_FORCE_RENEWAL",
                                        "TS_DEBUG_DISABLE_UDP_GRO",
                                        "TS_DEBUG_DISABLE_UDP_GSO",
                                        "TS_DEBUG_FIREWALL_MODE",
                                        "TS_DEBUG_FORCE_ALL_IPV6_ENDPOINTS",
                                        "TS_DEBUG_LOG_RATE",
                                        "TS_DEBUG_LOG_SSH",
                                        "TS_DEBUG_MAGIC_DNS_DUAL_STACK",
                                        "TS_DEBUG_NETCHECK_UDP_BIND",
                                        "TS_DEBUG_SSH_EXEC",
                                        "TS_DEBUG_SSH_VLOG",
                                        "TS_DISABLE_FEATURE",
                                        "TS_DISABLE_PORTMAPPER",
                                        "TS_DISABLE_SSH_SERVER",
                                        "TS_DISABLE_UPNP",
                                        "TS_FORCE_NOISE_443",
                                        "TS_NO_LOGS_NO_SUPPORT",
                                        "TS_PERMIT_CERT_UID",
                                        "TS_SSH_DISABLE_FORWARDING",
                                        "TS_SSH_DISABLE_PTY",
                                        "TS_SSH_DISABLE_SFTP",
                                        "TS_SSH_FORWARD_GATEWAY_PORTS",
                                        "TS_SSH_HUP_ESCALATION",
                                        "TS_SSH_IDLE_TIMEOUT",
                                        "TS_SSH_IO_DRAIN_TIMEOUT",
                                        "TS_SSH_LOGIN_GRACE_TIME",
                                        "TS_SSH_SHUTDOWN_TIMEOUT",
                                        "TS_TUN_DISABLE_TCP_GRO",
                                        "TS_TUN_DISABLE_UDP_GRO",
                                        "TS_USE_CACHED_NETMAP"};
    for (size_t i = 0; i < sizeof knobs / sizeof *knobs; i++) {
        const char *v = getenv(knobs[i]);
        char quoted[LOG_LINE_MAX];
        if (v && *v) {
            flag_quote(quoted, sizeof quoted, v);
            log_printf("user bugreport: envknob: %s=%s", knobs[i], quoted);
        }
    }
}
/* def.Bool: strconv.ParseBool of a query parameter, false when absent or invalid. */
static int query_bool(struct localapi_req *r, const char *name)
{
    char text[LOCALAPI_QUERY_MAX];
    const char *v = localapi_query(r, name, text);
    int b = 0;
    return v && !flag_parse_bool(v, &b) && b;
}
/* A recording's body streams to record_end. */
int localapi_bugreport_streams(struct localapi_req *r)
{
    return query_bool(r, "record");
}
struct bug_record {
    struct localapi_req *request;
    struct bug_record *next;
    char start[LOCALAPI_BUG_MARKER_MAX];
    uint8_t recording, input_done; /* input_done: a recording's body ended during diagnosis */
    uint8_t owns_logs;
};
LOCALAPI_STATE(bug_record_of, struct bug_record);
/* The end marker, then TryFlushLogs as the reference's handler returns. */
static void log_end(const struct bug_record *record, char end[LOCALAPI_BUG_MARKER_MAX])
{
    marker(end);
    log_printf("user bugreport end: %s", end);
    if (record->owns_logs)
        ipn_debug_record_logs_stop();
    logtail_flush();
}
static void reply_end(struct bug_record *record)
{
    char end[LOCALAPI_BUG_MARKER_MAX], body[2 * LOCALAPI_BUG_MARKER_MAX + 2];
    log_end(record, end);
    size_t n = fmt(body, sizeof body, "%s\n%s\n", record->start, end);
    localapi_defer(record->request, NULL);
    localapi_reply_bytes(record->request, 200, "text/plain", body, n);
}
static void reply_start(struct localapi_req *r, const char *start)
{
    char body[LOCALAPI_BUG_MARKER_MAX + 1];
    size_t n = fmt(body, sizeof body, "%s\n", start);
    localapi_reply_bytes(r, 200, "text/plain", body, n);
    logtail_flush();
}

/* Each --diagnose request gets a doctor run of its own, one at a time in arrival order:
 * the queue's head owns the active run once diagnosis_started. A run advances one step per
 * loop turn and waits while logtail's ring lacks room for a step. */
static void diagnosis_tick(struct loop_timer *timer);
static struct loop_timer localapi_diagnosis_timer = {.cb = diagnosis_tick};
static struct bug_record *localapi_diagnosis_queue;
static int localapi_diagnosis_started;
enum {
    DIAGNOSIS_STEP_ENTRIES = DOCTOR_STEP_LINES + 1, /* and the end marker that may follow */
    DIAGNOSIS_BUSY_MS = 100 /* retry while another user holds the doctor or the room wait */
};

static void diagnosis_wake(void)
{
    /* A due timer runs before epoll. A one-ms delay lets I/O run between steps. */
    loop_timer_set(&localapi_diagnosis_timer, 1);
}
/* The link that holds record in the queue, or the empty tail link when it is not queued. */
static struct bug_record **queue_link(const struct bug_record *record)
{
    struct bug_record **link = &localapi_diagnosis_queue;
    while (*link && *link != record)
        link = &(*link)->next;
    return link;
}
static void diag(void *ctx, const char *line)
{
    (void)ctx;
    log_printf("diag: %s", line);
}
/* The head's run is over: answer it, or let a recording client end it, and go on. */
static void diagnosis_done(void)
{
    struct bug_record *record = localapi_diagnosis_queue;
    localapi_diagnosis_queue = record->next;
    localapi_diagnosis_started = 0;
    if (!record->recording) {
        localapi_defer(record->request, NULL);
        reply_start(record->request, record->start);
    } else {
        record->owns_logs = (uint8_t)ipn_debug_record_logs_start();
        if (record->input_done)
            reply_end(record);
        else
            localapi_receive_resume(record->request);
    }
    if (localapi_diagnosis_queue)
        diagnosis_wake();
}
/* What the queue's head run does on this tick. */
enum diagnosis_next {
    DIAGNOSIS_STEP,  /* the doctor's next step */
    DIAGNOSIS_WAIT,  /* nothing: logtail wakes the run once its ring has room */
    DIAGNOSIS_RETRY, /* try again after DIAGNOSIS_BUSY_MS */
    DIAGNOSIS_END
};
/* Asks logtail for room for a step, then starts the doctor's run if it has not started; each
 * errno is read from the call that returned it. */
static enum diagnosis_next diagnosis_ready(void)
{
    int room = logtail_wait_room(DIAGNOSIS_STEP_ENTRIES, diagnosis_wake);
    if (room == EAGAIN)
        return DIAGNOSIS_WAIT;
    if (room == EBUSY)
        return DIAGNOSIS_RETRY;
    if (room)
        return DIAGNOSIS_END;
    if (localapi_diagnosis_started)
        return DIAGNOSIS_STEP;
    enum doctor_start_result start = doctor_start(diag, NULL);
    localapi_diagnosis_started = start == DOCTOR_STARTED;
    if (start == DOCTOR_BUSY)
        return DIAGNOSIS_RETRY;
    return start == DOCTOR_STARTED ? DIAGNOSIS_STEP : DIAGNOSIS_END;
}
static void diagnosis_tick(struct loop_timer *timer)
{
    (void)timer;
    if (!localapi_diagnosis_queue)
        return;
    switch (diagnosis_ready()) {
    case DIAGNOSIS_STEP:
        if (doctor_step(ipn_netmap()) == DOCTOR_MORE)
            diagnosis_wake();
        else
            diagnosis_done();
        break;
    case DIAGNOSIS_RETRY:
        loop_timer_set(&localapi_diagnosis_timer, DIAGNOSIS_BUSY_MS);
        break;
    case DIAGNOSIS_END:
        diagnosis_done();
        break;
    case DIAGNOSIS_WAIT:
        break;
    }
}
/* The client left: its run stops, as the reference's checks stop logging with the request's
 * context, and a recording still logs its end marker. */
static void record_cancel(void *ctx)
{
    struct bug_record *record = bug_record_of(ctx);
    struct bug_record **link = queue_link(record);
    if (record == localapi_diagnosis_queue && localapi_diagnosis_started) {
        doctor_stop();
        localapi_diagnosis_started = 0;
    }
    if (*link) {
        *link = record->next;
        if (localapi_diagnosis_queue)
            diagnosis_wake();
    }
    if (record->recording) {
        char end[LOCALAPI_BUG_MARKER_MAX];
        log_end(record, end);
    }
}
static void record_end(struct localapi_req *r, const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    struct bug_record *record = bug_record_of(r);
    if (!*queue_link(record)) {
        reply_end(record);
        return;
    }
    record->input_done = 1;
    localapi_defer(r, record_cancel);
}

static void log_signature(void)
{
    static const char prefix[] = "user bugreport tailnet lock signature: ";
    static char line[sizeof prefix - 1 + IPN_TKA_SIGNATURE_TEXT_MAX];
    memcpy(line, prefix, sizeof prefix - 1);
    ipn_tka_self_signature(line + sizeof prefix - 1, IPN_TKA_SIGNATURE_TEXT_MAX);
    size_t len = strlen(line);
    line[len++] = '\n';
    write_all(2, line, len);
    log_printf_relay(line, len);
}

static void log_info(struct localapi_req *r, const char *start)
{
    char query[LOCALAPI_BUGREPORT_NOTE_MAX + 1];
    log_printf("user bugreport: %s", start);
    const char *note = url_query(localapi_query_text(r), "note", query, sizeof query);
    if (note && *note)
        log_printf("user bugreport note: %s", note);
    log_hostinfo();
    /* OverallError: errors.Join of every warning, one line per warning in one entry. */
    char joined[LOG_LINE_MAX];
    if (!ipn_health_lines(joined, sizeof joined))
        fmt_copy(joined, sizeof joined, "ok");
    log_printf("user bugreport health: %s", joined);
    log_node();
    log_knobs();
    logtail_record(1, "UserBugReportOS", json_null);
    if (ipn_tka_active()) {
        logtail_record(1, "UserBugReportTailnetLockStatus", ipn_tka_status);
        log_signature();
    }
}
void localapi_serve_bugreport(struct localapi_req *r)
{
    char start[LOCALAPI_BUG_MARKER_MAX];
    marker(start);
    log_info(r, start);
    int diagnostic = UTS_HAS_DOCTOR && query_bool(r, "diagnose");
    int recording = query_bool(r, "record");
    if (!diagnostic && !recording) {
        reply_start(r, start);
        return;
    }
    struct bug_record *record = bug_record_of(r);
    record->request = r;
    record->recording = (uint8_t)recording;
    memcpy(record->start, start, strlen(start) + 1);
    if (recording) {
        metric_inc(LOCALAPI_BUG);
        localapi_receive(r, record_end, record_cancel);
    } else {
        localapi_defer(r, record_cancel);
    }
    if (diagnostic) {
        *queue_link(NULL) = record;
        if (localapi_diagnosis_queue == record)
            diagnosis_wake();
    } else {
        record->owns_logs = (uint8_t)ipn_debug_record_logs_start();
        localapi_receive_resume(r);
    }
}

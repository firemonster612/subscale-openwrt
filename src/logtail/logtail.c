/* Log policy and the upload loop: the opt-outs, the log target, and when bodies go out.
 * After logpolicy/logpolicy.go and logtail/logtail.go,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "logtail/logtail.h"
#include "base/flag_duration.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/random.h"
#include "logtail/logtail_internal.h"
#include "metrics/metrics.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    FLUSH_DELAY_MS = 2000, /* defaultFlushDelay */
    RETRY_MS = 30000,      /* a failed upload waits 30 to 60 s ... */
    RETRY_MAX_MS = 300000  /* ... or Retry-After, at most 5 minutes */
};
enum logtail_state {
    IDLE,
    SENDING,
    RETRYING
};
static struct logtail {
    struct loop_timer timer, flush_timer;
    enum logtail_state state;
    uint8_t uploading, watching, delivering; /* delivering: inside a listener */
    uint8_t disabled, debug_wakes, flush_pending, noop_pending;
    uint32_t proc_id;
    uint64_t proc_seq, failure_ms, flush_ms, http_calls;
    unsigned failures;
    struct logtail_id id;
    struct logtail_url url;
    char last_error[160];
    void (*room_ready)(void);
    struct {
        logtail_watch_fn *fn;
        void *ctx;
    } watch[LOGTAIL_WATCH_MAX];
    char entry[LOGTAIL_ENTRY_MAX];
    struct logtail_body body;
    struct logtail_ring ring;
} logtail;

const char *logtail_public_id(void)
{
    return *logtail.id.public_hex ? logtail.id.public_hex : LOGTAIL_ZERO_ID;
}

static void upload_done(unsigned status, uint64_t retry_ms, const char *error);
static void send_body(void)
{
    logtail.state = SENDING;
    logtail.http_calls++;
    if (*logtail.url.unusable) /* a target the reference keeps: never another server */
        upload_done(0, 0, logtail.url.unusable);
    else if (logtail_upload_start(&logtail.url, &logtail.body, upload_done))
        upload_done(0, 0, "log upload could not start");
}
/* drainPending: the next body, sent at once, or idle when nothing is left. */
static void send_next(void)
{
    if (!logtail.uploading) {
        logtail.state = IDLE;
        return;
    }
    logtail_body_fill(&logtail.body, &logtail.ring);
    if (!logtail.body.len) {
        logtail.state = IDLE;
        return;
    }
    send_body();
}
uint64_t logtail_retry_delay(uint64_t retry_ms)
{
    if (!retry_ms) {
        uint32_t jitter;
        random_bytes(&jitter, sizeof jitter);
        retry_ms = RETRY_MS + jitter % RETRY_MS;
    }
    return retry_ms < RETRY_MAX_MS ? retry_ms : RETRY_MAX_MS;
}
static void wake_writer(void)
{
    if (logtail.room_ready) {
        void (*ready)(void) = logtail.room_ready;
        logtail.room_ready = NULL;
        ready();
    }
}
/* Logger.uploading's retry loop: each distinct error is printed once, success after a
 * failure is reported, and the same body is resent after Retry-After or 30 to 60 s. */
static void upload_done(unsigned status, uint64_t retry_ms, const char *error)
{
    uint64_t now = loop_now();
    if (status == 200) {
        if (logtail.failures) {
            char took[FMT_DURATION_MAX];
            fmt_duration(took, sizeof took,
                         (int64_t)((now - logtail.failure_ms + 500) / 1000) * 1000000000);
            fd_printf(2, "logtail: upload succeeded after %u failures and %s\n", logtail.failures,
                      took);
        }
        logtail.failures = 0;
        logtail.last_error[0] = 0;
        send_next();
        wake_writer();
        return;
    }
    logtail.failures++;
    logtail.failure_ms = now; /* as the reference, the last failure's time */
    if (strcmp(error, logtail.last_error) != 0) {
        fd_printf(2, "logtail: upload: %s\n", error);
        fmt_copy(logtail.last_error, sizeof logtail.last_error, error);
    }
    if (!logtail.uploading) {
        logtail.state = IDLE;
        return;
    }
    logtail.state = RETRYING;
    loop_timer_set(&logtail.timer, logtail_retry_delay(retry_ms));
}
static void tick(struct loop_timer *timer)
{
    (void)timer;
    if (logtail.state == RETRYING)
        send_body();
    else if (logtail.noop_pending) {
        logtail.noop_pending = 0;
        logtail.http_calls++;
    } else
        send_next();
}

static void note_wake(void)
{
    logtail.flush_pending = 0;
    if (logtail.debug_wakes)
        fd_printf(2, "logtail: try drain wake, numHTTP: %llu\n",
                  (unsigned long long)logtail.http_calls);
}

void logtail_flush(void)
{
    note_wake();
    if (logtail.state == IDLE && (logtail.ring.used || logtail.noop_pending)) {
        loop_timer_stop(&logtail.timer);
        tick(&logtail.timer);
    }
}

static void flush_elapsed(struct loop_timer *timer)
{
    (void)timer;
    logtail_flush();
}

void logtail_disable(void)
{
    if (logtail.disabled)
        return;
    logtail.disabled = 1;
    logtail.uploading = logtail.noop_pending = 0;
    setenv(FLAG_NO_LOGS_ENV, "true", 1);
    logtail.ring.used = logtail.ring.dropped = 0;
    if (logtail.state != SENDING) {
        loop_timer_stop(&logtail.timer);
        logtail.state = IDLE;
    }
    wake_writer();
}

int logtail_wait_room(unsigned n, void (*ready)(void))
{
    if (!logtail.uploading ||
        logtail.ring.used + (size_t)n * LOGTAIL_ENTRY_STORAGE_MAX <= LOGTAIL_PACED_RING_SIZE) {
        if (logtail.room_ready == ready)
            logtail.room_ready = NULL;
        return 0;
    }
    if (logtail.room_ready && logtail.room_ready != ready)
        return EBUSY;
    logtail.room_ready = ready;
    logtail_flush();
    return EAGAIN;
}
int logtail_watch(logtail_watch_fn *fn, void *ctx)
{
    for (unsigned i = 0; i < LOGTAIL_WATCH_MAX; i++)
        if (!logtail.watch[i].fn) {
            logtail.watch[i].fn = fn;
            logtail.watch[i].ctx = ctx;
            logtail.watching++;
            return 0;
        }
    return -1;
}
void logtail_unwatch(void *ctx)
{
    for (unsigned i = 0; i < LOGTAIL_WATCH_MAX; i++)
        if (logtail.watch[i].fn && logtail.watch[i].ctx == ctx) {
            logtail.watch[i].fn = NULL;
            logtail.watching--;
        }
}
static void notify_listeners(const char *entry, size_t len)
{
    logtail.delivering = 1;
    for (unsigned i = 0; i < LOGTAIL_WATCH_MAX; i++)
        if (logtail.watch[i].fn)
            logtail.watch[i].fn(logtail.watch[i].ctx, entry, len);
    logtail.delivering = 0;
}

#ifndef UTS_OMIT_NETLOG
char *logtail_audit_buffer(void)
{
    return logtail.delivering ? NULL : logtail.entry;
}

void logtail_audit_tap(const char *entry, size_t len)
{
    if (!logtail.delivering && logtail.watching)
        notify_listeners(entry, len);
}
#endif

/* sendLocked: tapSend to the listeners, then the ring unless uploads are off. */
static void send_entry(size_t len)
{
    notify_listeners(logtail.entry, len);
    if (logtail.uploading)
        logtail_ring_push(&logtail.ring, (const uint8_t *)logtail.entry, len);
    else if (logtail.debug_wakes && !logtail.disabled)
        logtail.noop_pending = 1; /* logpolicy's pretend-success transport */
    else
        return;
    if (!logtail.flush_ms) {
        note_wake();
        if (logtail.state == IDLE)
            loop_timer_set(&logtail.timer, 0);
    } else if (!logtail.flush_pending) {
        logtail.flush_pending = 1;
        loop_timer_set(&logtail.flush_timer, logtail.flush_ms);
    }
}

static int wants_entry(void)
{
    return logtail.uploading || logtail.watching || (logtail.debug_wakes && !logtail.disabled);
}
/* Logger.Write for one log_printf line. A listener that logs while it runs would overwrite
 * the entry being delivered, so its line is dropped. */
static void tap(const char *line, size_t n)
{
    ++logtail.proc_seq;
    if (logtail.delivering) {
        logtail.ring.dropped += logtail.uploading;
        return;
    }
    if (!wants_entry())
        return;
    struct timespec now;
    char metrics[LOGTAIL_METRICS_MAX];
    (void)timespec_get(&now, TIME_UTC);
    metrics_logtail_delta(metrics, sizeof metrics, loop_now());
    const struct logtail_meta m = {now.tv_sec, (uint32_t)now.tv_nsec, logtail.proc_id,
                                   logtail.proc_seq, metrics};
    size_t len = logtail_entry(logtail.entry, sizeof logtail.entry, &m, line, n);
    if (len)
        send_entry(len);
    else if (logtail.uploading)
        logtail.ring.dropped++;
}
void logtail_record(unsigned level, const char *type, logtail_json_fn *write)
{
    ++logtail.proc_seq;
    if (logtail.delivering || !wants_entry())
        return;
    struct timespec now;
    (void)timespec_get(&now, TIME_UTC);
    const struct logtail_meta m = {now.tv_sec, (uint32_t)now.tv_nsec, logtail.proc_id,
                                   logtail.proc_seq, ""};
    size_t len = logtail_entry_record(logtail.entry, sizeof logtail.entry, &m, level, type, write);
    if (len)
        send_entry(len);
    else if (logtail.uploading)
        logtail.ring.dropped++;
}
/* getLogTarget and Options.init: the policy's target, else TS_LOG_TARGET, when it names a
 * host, else log.tailscale.com. */
static void choose_target(const char *policy_target)
{
    const char *target = policy_target && *policy_target ? policy_target : getenv("TS_LOG_TARGET");
    char why[256];
    if (target && *target) {
        if (!logtail_url_parse(&logtail.url, target, logtail.id.private_hex, why, sizeof why)) {
            log_printf("You have enabled a non-default log target. Doing without being told to "
                       "by Tailscale staff or your network administrator will make getting "
                       "support difficult.");
            return;
        }
        log_printf("logpolicy: invalid TS_LOG_TARGET \"%s\": %s; using default log host", target,
                   why);
    }
    logtail_url_parse(&logtail.url, "https://" LOGTAIL_DEFAULT_HOST, logtail.id.private_hex, why,
                      sizeof why);
}
uint64_t logtail_flush_delay(void)
{
    const char *value = getenv("TS_DEBUG_LOGTAIL_FLUSHDELAY");
    if (!value || !*value)
        return flag_env_bool("IN_TS_TEST") ? 0 : FLUSH_DELAY_MS;
    int64_t ns;
    char error[LOG_LINE_MAX];
    if (flag_duration_parse_error(value, &ns, error, sizeof error)) {
        log_printf("invalid TS_DEBUG_LOGTAIL_FLUSHDELAY: %s", error);
        exit(1);
    }
    return ns > 0 ? ((uint64_t)ns + 999999) / 1000000 : 0;
}

void logtail_init(void)
{
    logtail.debug_wakes = (uint8_t)flag_env_bool("TS_DEBUG_LOGTAIL_WAKES");
}

void logtail_start(const char *policy_target)
{
    char note[512];
    logtail_id_load(&logtail.id, note, sizeof note);
    /* As logpolicy, logging off keeps the logger and swaps in a transport that sends
     * nothing, so live listeners still get every line. */
    if (flag_env_no_logs_no_support()) {
        log_printf("You have disabled logging. Tailscale will not be able to provide support.");
    } else {
        choose_target(policy_target);
        logtail.uploading = !logtail.disabled;
    }
    logtail.flush_ms = logtail_flush_delay();
    logtail.timer.cb = tick;
    logtail.flush_timer.cb = flush_elapsed;
    random_bytes(&logtail.proc_id, sizeof logtail.proc_id);
    if (!logtail.proc_id)
        logtail.proc_id = 7;
    if (flag_env_bool("TS_DEBUG_LOGTAIL")) {
        static const char started[] = "logtail started";
        fd_printf(2, "%s\n", started);
        tap(started, sizeof started - 1);
    }
    log_printf_tap(tap);
    log_printf("LogID: %s", logtail.id.public_hex);
    if (*note)
        log_printf("%s", note);
}

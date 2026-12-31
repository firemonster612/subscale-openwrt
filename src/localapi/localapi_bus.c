/* The IPN bus: watch-ipn-bus streams, which read their queues (localapi_bus_queue.h), and the
 * notifications ipn pushes into them. */
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/parse.h"
#include "base/random.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_notify.h"
#include "ipn/ipn_serve.h"
#include "ipn/ipn_state.h"
#include "localapi/localapi_bus_queue.h"
#include "localapi/localapi_file_progress.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_notify_profiles.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

/* What a watch sends after its queue, as ipnlocal's lagging-session handling. */
enum watch_phase {
    WATCH_LIVE,
    WATCH_SUSPENDING, /* a last Suspended line, then nothing until resume-ipn-bus */
    WATCH_SUSPENDED,
    WATCH_CLOSING, /* a last ErrMessage line, then the end of the body */
    WATCH_CLOSED
};

struct watch {
    uint64_t mask;
    struct loop_timer engine_updates;
    struct localapi_notify_profiles profiles;
    char session[IPN_SESSION_ID_LEN + 1];
    int8_t queue; /* its localapi_bus_queue watcher, or -1 once cancelled */
    uint8_t phase;
};
LOCALAPI_STATE(watch_of, struct watch);

/* Each open watch's request, by its queue watcher. A queue watcher is open exactly while its
 * entry is set, so notifications go to all of them (~0u). */
static struct localapi_req *localapi_bus_watchers[LOCALAPI_CONNS_MAX];

enum {
    ENGINE_STATUS_INTERVAL_MS = 2000
};

static void poll_engine(struct loop_timer *timer)
{
    engine_request_status();
    loop_timer_set(timer, ENGINE_STATUS_INTERVAL_MS);
}

static void cancel_watch(void *request)
{
    struct watch *watch = watch_of(request);
    if (watch->queue < 0)
        return;
    loop_timer_stop(&watch->engine_updates);
    localapi_profiles_clear(&watch->profiles);
    metric_change(WATCH_BUS_CURRENT, -1);
    localapi_bus_queue_close(watch->queue);
    localapi_bus_watchers[watch->queue] = NULL;
    watch->queue = -1;
    ipn_serve_session_close(watch->session);
}

/* Acts on watchers the last notification left behind, and wakes the rest to send it. A
 * watcher whose unsent line was dropped for room cannot finish it, so its body just ends. */
static void settle(void)
{
    for (int i = 0; i < LOCALAPI_CONNS_MAX; i++) {
        struct localapi_req *r = localapi_bus_watchers[i];
        if (!r)
            continue;
        struct watch *watch = watch_of(r);
        enum localapi_bus_lag lag = localapi_bus_queue_lag(i);
        if (lag == LOCALAPI_BUS_TORN) {
            metric_inc(WATCH_BUS_CLOSED);
            localapi_watch_cancel(r);
            continue;
        }
        if (lag && watch->phase == WATCH_LIVE && watch->mask & IPN_NOTIFY_SUSPEND) {
            metric_inc(WATCH_BUS_SUSPENDED);
            watch->phase = WATCH_SUSPENDING;
        } else if (lag && watch->phase == WATCH_LIVE) {
            metric_inc(WATCH_BUS_CLOSED);
            watch->phase = WATCH_CLOSING;
        }
        localapi_stream_restart(r);
    }
}

/* The line a watch that fell behind ends with (ipnlocal/local.go:4263-4290). */
static size_t last_line(char *out, size_t cap, enum watch_phase phase)
{
    struct json_w w;
    json_w_init(&w, out, cap);
    struct ipn_notify n = {.state = -1, .suspended = phase == WATCH_SUSPENDING};
    if (phase == WATCH_CLOSING)
        n.err_message = "IPN bus consumer fell behind; closing watch";
    localapi_notify_write(&w, &n, NULL, 0, NULL);
    if (w.overflow || w.len == w.cap)
        return 0;
    out[w.len] = '\n';
    return w.len + 1;
}

static size_t next_piece(struct localapi_req *r, char *out, size_t cap)
{
    struct watch *watch = watch_of(r);
    size_t n = localapi_bus_queue_read(watch->queue, out, cap);
    if (n)
        return n;
    if (watch->phase == WATCH_CLOSED) {
        cancel_watch(r);
        return LOCALAPI_STREAM_END;
    }
    if (watch->phase != WATCH_SUSPENDING && watch->phase != WATCH_CLOSING)
        return LOCALAPI_STREAM_WAIT;
    n = last_line(out, cap, watch->phase);
    if (!n)
        return LOCALAPI_STREAM_FULL;
    watch->phase = watch->phase == WATCH_SUSPENDING ? WATCH_SUSPENDED : WATCH_CLOSED;
    return n;
}

static void write_live(struct json_w *w, int queue, const void *ctx)
{
    struct watch *watch = watch_of(localapi_bus_watchers[queue]);
    localapi_notify_write(w, ctx, NULL, watch->mask, &watch->profiles);
}

void localapi_notify(const struct ipn_notify *n)
{
    struct ipn_notify scratch;
    localapi_bus_queue_send(~0u, write_live, localapi_file_notify_prepare(n, &scratch));
    settle();
}

/* ctx is the suggested exit node's stable ID, or NULL. */
static void write_initial(struct json_w *w, int queue, const void *ctx)
{
    const struct watch *watch = watch_of(localapi_bus_watchers[queue]);
    struct ipn_notify n = {.state = -1, .initial = 1, .suggested_exit = ctx};
    if (watch->mask & IPN_NOTIFY_INITIAL_STATE) {
        n.state = ipn_state();
        if (n.state == IPN_NEEDS_LOGIN && *ipn_auth_url())
            n.browse_to_url = ipn_auth_url();
    }
    n.prefs = (watch->mask & IPN_NOTIFY_INITIAL_PREFS) != 0;
    localapi_notify_write(w, &n, watch->mask & IPN_NOTIFY_INITIAL_STATE ? watch->session : NULL,
                          watch->mask, NULL);
}

/* The suggested exit node an initial notification for mask reports, or NULL. Choosing it
 * tells the watches listening when it changes, so it is chosen before the notification is
 * written (writers send nothing), as ipnlocal's buildInitialNotifyLocked does. */
static const char *suggest_exit(uint64_t mask)
{
    const char *error;
    const struct nm_node *node = mask & IPN_NOTIFY_INITIAL_EXIT ? ipn_suggest_exit(&error) : NULL;
    return node ? netmap_string(ipn_netmap(), node->stable_id) : NULL;
}

/* Queues the initial notification the watch's mask asks for, if any; -1 if it cannot. The
 * caller settles the watchers that made room for it. */
static int queue_initial(const struct watch *watch, const char *exit)
{
    const uint64_t initial = IPN_NOTIFY_INITIAL_STATE | IPN_NOTIFY_INITIAL_PREFS |
        IPN_NOTIFY_INITIAL_STATUS | IPN_NOTIFY_INITIAL_DRIVE | IPN_NOTIFY_INITIAL_EXIT |
        IPN_NOTIFY_INITIAL_VERSION | IPN_NOTIFY_POLICY | IPN_NOTIFY_WIREGUARD;
    if (watch->mask & initial)
        localapi_bus_queue_send(1u << watch->queue, write_initial, exit);
    return localapi_bus_queue_lag(watch->queue) ? -1 : 0;
}

static const char *mask_error(uint64_t mask)
{
    if (mask & IPN_NOTIFY_IN_PROCESS)
        return "NotifyInProcessNoDisconnect is only valid for in-process IPN bus subscribers";
    if (mask & IPN_NOTIFY_OBSOLETE_LIMIT)
        return "the NotifyRateLimit IPN bus subscription bit is no longer supported";
    if (mask & IPN_NOTIFY_OBSOLETE_NETMAP)
        return "the NotifyInitialNetMap IPN bus subscription bit is no longer supported; seed "
               "from NotifyInitialStatus instead";
    if ((mask & IPN_NOTIFY_SUSPEND) && !(mask & IPN_NOTIFY_INITIAL_STATE))
        return "NotifySuspendWhenBehind requires NotifyInitialState";
    return NULL;
}

void localapi_serve_watch_ipn_bus(struct localapi_req *r)
{
    char v[LOCALAPI_QUERY_MAX];
    struct watch *watch = watch_of(r);
    uint8_t session[IPN_SESSION_ID_LEN / 2];
    const char *m = localapi_form_value(r, "mask", v, sizeof v);
    memset(watch, 0, sizeof *watch);
    watch->queue = -1;
    random_bytes(session, sizeof session);
    hex_encode(watch->session, session, sizeof session);
    if (m && *m && parse_u64(m, strlen(m), 10, &watch->mask)) {
        localapi_reply_error(r, 400, "bad mask");
        return;
    }
    const char *error = mask_error(watch->mask);
    if (error) {
        localapi_reply_error(r, 400, error);
        return;
    }
    /* Before this watch is registered: health and exit node changes not yet sent go to the
     * watches already open, and not to this one ahead of its initial notification. */
    ipn_health_watch_open();
    const char *exit = suggest_exit(watch->mask);
    int queue = localapi_bus_queue_open(localapi_permit_write(r) ? LOCALAPI_BUS_STORE_BYTES
                                                                 : LOCALAPI_BUS_READER_BYTES);
    if (queue >= 0) {
        metric_inc(WATCH_BUS_CURRENT);
        watch->queue = (int8_t)queue;
        localapi_bus_watchers[queue] = r;
    }
    if (queue < 0 || queue_initial(watch, exit)) {
        cancel_watch(r);
        settle();
        localapi_reply_error(r, 503, "cannot create initial notification");
        return;
    }
    settle();
    ipn_serve_session_open(watch->session, localapi_watch_cancel, r);
    localapi_defer(r, cancel_watch);
    if (watch->mask & IPN_NOTIFY_ENGINE) {
        watch->engine_updates.cb = poll_engine;
        loop_timer_set(&watch->engine_updates, ENGINE_STATUS_INTERVAL_MS);
    }
    localapi_stream(r, next_piece);
}

/* The open watch with session id that has not been closed for falling behind, or NULL. */
static struct localapi_req *find_session(const char *id)
{
    for (int i = 0; id && i < LOCALAPI_CONNS_MAX; i++) {
        struct localapi_req *r = localapi_bus_watchers[i];
        if (r && watch_of(r)->phase < WATCH_CLOSING && !strcmp(watch_of(r)->session, id))
            return r;
    }
    return NULL;
}

/* Restarts a watch, suspended or not, from its initial notification, as
 * LocalBackend.ResumeWatchNotifications (ipnlocal/local.go:3995-4030). One that cannot get
 * it stays behind. */
void localapi_serve_resume_ipn_bus(struct localapi_req *r)
{
    char id[LOCALAPI_QUERY_MAX];
    const char *session = localapi_form_value(r, "session", id, sizeof id);
    struct localapi_req *watcher = find_session(session);
    if (!watcher) {
        char quoted[2 * LOCALAPI_QUERY_MAX], msg[sizeof quoted + 32];
        flag_quote(quoted, sizeof quoted, session ? session : "");
        fmt(msg, sizeof msg, "no IPN bus watch session %s", quoted);
        localapi_reply_error(r, 404, msg);
        return;
    }
    struct watch *watch = watch_of(watcher);
    localapi_profiles_clear(&watch->profiles);
    localapi_bus_queue_restart(watch->queue);
    watch->phase = WATCH_LIVE;
    int failed = queue_initial(watch, suggest_exit(watch->mask));
    settle();
    if (failed)
        localapi_reply_error(r, 503, "cannot create initial notification");
    else
        localapi_reply_no_content(r);
}

#ifndef UTS_OMIT_DEBUG
struct injected_notify {
    const char *body;
    size_t len;
};

static void write_injected(struct json_w *w, int queue, const void *ctx)
{
    const struct injected_notify *n = ctx;
    struct watch *watch = watch_of(localapi_bus_watchers[queue]);
    localapi_notify_write_injected(w, n->body, n->len, watch->mask, &watch->profiles);
}

void localapi_notify_raw(const char *body, size_t len)
{
    struct injected_notify n = {body, len};
    localapi_bus_queue_send(~0u, write_injected, &n);
    settle();
}
#endif

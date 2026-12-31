/* logtail: uploads the daemon's log lines to the log server, as the reference's
 * logpolicy and logtail do for tailscaled. Lines wait in a bounded RAM ring instead of
 * filch files, and unsent lines die with the process. */
#ifndef SUBSCALE_LOGTAIL_H
#define SUBSCALE_LOGTAIL_H
#include <stddef.h>
#include <stdint.h>

/* The zero logid.PublicID's text. */
#define LOGTAIL_ZERO_ID "0000000000000000000000000000000000000000000000000000000000000000"
struct json_w;
typedef void logtail_json_fn(struct json_w *w);
#ifndef UTS_OMIT_LOGTAIL
/* The reference registers its wake knob before processing daemon flags. */
void logtail_init(void);
/* After loop_init. Loads or creates <logs dir>/tailscaled.log.conf and prints the
 * reference's startup lines. Unless the opt-out (flag_env_no_logs_no_support) disables
 * logging, log_printf lines are then uploaded to the log target: policy_target (the
 * system policy's LogTarget, or NULL), else TS_LOG_TARGET, else log.tailscale.com. */
void logtail_start(const char *policy_target);
/* The public log ID as 64 hex digits; all zeros before logtail_start. */
const char *logtail_public_id(void);
/* Logger.StartFlush: uploads pending lines now unless an upload or retry wait is under way. */
void logtail_flush(void);
/* Stop uploads for the lifetime of the process and opt out of log support. */
void logtail_disable(void);
/* Logger's flush delay in milliseconds, rounded up if positive. */
uint64_t logtail_flush_delay(void);
/* The bounded Retry-After delay, or the logtail default jitter when absent. */
uint64_t logtail_retry_delay(uint64_t retry_ms);
/* Asks for room in the upload ring for n more ordinary log entries; n up to 15 fits the
 * ring. Returns 0 when they fit now or uploads are off. Otherwise starts the pending upload,
 * arms ready to run once an upload succeeds (ready then asks again), and returns EAGAIN.
 * One waiter at a time: while another ready is armed, returns EBUSY and arms nothing. */
int logtail_wait_room(unsigned n, void (*ready)(void));
/* RegisterLogTap: a live listener gets each entry's JSON envelope, newline included, as it
 * is logged, whether or not uploads are on. It runs inside log_printf, so it must not
 * block, and a line it logs itself is dropped. */
enum {
    LOGTAIL_DEBUG_TEXT_MAX = 16 * 1024,
    LOGTAIL_RECORD_MAX = 256 * 1024,              /* logtail.maxSize, before metadata */
    LOGTAIL_ENTRY_MAX = LOGTAIL_RECORD_MAX + 128, /* metadata and newline */
    LOGTAIL_WATCH_MAX = 3 /* below root's 4 LocalAPI connections, so root can still ask */
};
typedef void logtail_watch_fn(void *ctx, const char *entry, size_t n);
/* Returns 0, or -1 when LOGTAIL_WATCH_MAX listeners are attached. */
int logtail_watch(logtail_watch_fn *fn, void *ctx);
/* Detaches every listener registered with ctx; safe from inside a listener. */
void logtail_unwatch(void *ctx);
/* logger.Logf.JSON: an entry {"<type>":<json>} at verbosity level, without text, for the
 * log server and listeners only; it does not reach stderr. */
void logtail_record(unsigned level, const char *type, logtail_json_fn *write);
void logtail_write_metadata(struct json_w *w, int64_t sec, uint32_t nsec, uint32_t proc_id,
                            uint64_t proc_seq);
#ifndef UTS_OMIT_NETLOG
/* The audit collection has its own HTTPS exchange to the reference log host. The path
 * and body stay borrowed until done. len/orig_len retain the encoding across retries. */
typedef void logtail_audit_done_fn(unsigned status, uint64_t retry_ms, const char *error);
int logtail_audit_post(const char *path, uint8_t *data, size_t *len, size_t *orig_len,
                       logtail_audit_done_fn *done);
void logtail_audit_cancel(void);
/* Borrow LOGTAIL_ENTRY_MAX bytes on the event loop through the next audit tap or copy. */
char *logtail_audit_buffer(void);
/* Publishes a newline-terminated audit entry to live listeners only. */
void logtail_audit_tap(const char *entry, size_t len);
#endif
#else
/* Without logtail the ID stays zero, as the reference's, and nothing is uploaded. */
static inline void logtail_init(void)
{
}
static inline void logtail_start(const char *policy_target)
{
    (void)policy_target;
}
static inline const char *logtail_public_id(void)
{
    return LOGTAIL_ZERO_ID;
}
static inline void logtail_flush(void)
{
}
static inline void logtail_disable(void)
{
}
static inline int logtail_wait_room(unsigned n, void (*ready)(void))
{
    (void)n;
    (void)ready;
    return 0;
}
static inline void logtail_record(unsigned level, const char *type, logtail_json_fn *write)
{
    (void)level;
    (void)type;
    (void)write;
}
#endif
#endif

/* LocalAPI's Taildrop notifications and outgoing transfer progress. */
#ifndef SUBSCALE_LOCALAPI_FILE_PROGRESS_H
#define SUBSCALE_LOCALAPI_FILE_PROGRESS_H
#include "base/gotime.h"
#include <stddef.h>
#include <stdint.h>

struct file_manifest;
struct ipn_notify;
struct json_w;
struct localapi_file_progress;

#ifndef UTS_OMIT_TAILDROP
struct localapi_file_status {
    struct gotime started;
    int64_t length, sent;
    uint8_t finished, succeeded;
};
struct localapi_outgoing_file {
    const char *id, *peer, *name;
    size_t peer_len;
    struct localapi_file_status status;
};
/* Like the reference, a multipart POST publishes its decoded manifest's first entry at once
 * and the rest with its next notification: the next part's start or the request's end.
 * Each entry is published once; post_end does nothing when none is left. */
void localapi_file_progress_manifest(struct file_manifest *m);
struct localapi_file_progress *
localapi_file_progress_part(struct file_manifest *m, const struct localapi_outgoing_file *file);
void localapi_file_progress_post_end(struct file_manifest *m);
struct localapi_file_progress *localapi_file_progress_start(const char *path, int64_t length);
/* Pass zero when the request body reaches EOF. */
void localapi_file_progress_sent(struct localapi_file_progress *p, size_t bytes);
void localapi_file_progress_finish(struct localapi_file_progress *p, int succeeded);
const struct ipn_notify *localapi_file_notify_prepare(const struct ipn_notify *n,
                                                      struct ipn_notify *scratch);
int localapi_file_notify_waiting(struct json_w *w, const char *name, const struct ipn_notify *n);
void localapi_file_notify_incoming(struct json_w *w, const char *name, const struct ipn_notify *n);
void localapi_file_notify_outgoing(struct json_w *w, const char *name, const struct ipn_notify *n);
#else
static inline const struct ipn_notify *localapi_file_notify_prepare(const struct ipn_notify *n,
                                                                    struct ipn_notify *scratch)
{
    (void)scratch;
    return n;
}
static inline int localapi_file_notify_waiting(struct json_w *w, const char *name,
                                               const struct ipn_notify *n)
{
    (void)w;
    (void)name;
    (void)n;
    return 0;
}
static inline void localapi_file_notify_incoming(struct json_w *w, const char *name,
                                                 const struct ipn_notify *n)
{
    (void)w;
    (void)name;
    (void)n;
}
static inline void localapi_file_notify_outgoing(struct json_w *w, const char *name,
                                                 const struct ipn_notify *n)
{
    (void)w;
    (void)name;
    (void)n;
}
#endif
#endif

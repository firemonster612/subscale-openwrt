/* The Warnable registry's serializers and its IPN bus publication. Without the health feature
 * there are no warnings, as health.Tracker reports when buildfeatures.HasHealth is false. */
#ifndef SUBSCALE_IPN_HEALTH_WATCH_H
#define SUBSCALE_IPN_HEALTH_WATCH_H
#include "health/health.h"
#include "proto/json_write.h"
#include <stddef.h>

struct netmap;

#ifndef UTS_OMIT_HEALTH
/* Append the shown warnings' texts to an open Status.Health array, as Tracker.Strings. */
void ipn_health_status_json(struct json_w *w, const struct netmap *m);
/* Write health.State, including the map's control messages. Legacy watches fold actions
 * into Text and retain the ETag of the original warning. */
void ipn_health_snapshot_json(struct json_w *w, const struct netmap *m, int actions);
/* Notify health watchers when a map changes the set of control messages. */
void ipn_health_control_changed(const struct netmap *m);
/* The shown warnings' texts, one per line as errors.Join writes them, cut to cap (0 only
 * counts); returns their count. */
size_t ipn_health_lines(char *out, size_t cap);
/* Before a new IPN bus watch registers: send the watches already open a pending change. */
static inline void ipn_health_watch_open(void)
{
    health_publish();
}
#else
static inline void ipn_health_status_json(struct json_w *w, const struct netmap *m)
{
    (void)w;
    (void)m;
}
static inline void ipn_health_control_changed(const struct netmap *m)
{
    (void)m;
}
static inline void ipn_health_snapshot_json(struct json_w *w, const struct netmap *m, int actions)
{
    (void)m;
    (void)actions;
    json_obj(w);
    json_key(w, "Warnings");
    json_null(w);
    json_obj_end(w);
}
static inline size_t ipn_health_lines(char *out, size_t cap)
{
    if (cap)
        out[0] = 0;
    return 0;
}
static inline void ipn_health_watch_open(void)
{
}
#endif
#endif

/* The Warnable registry, as health.Tracker's warnableVal: producers push state the moment it
 * changes, and the registry keeps when each Warnable broke and a bounded copy of its argument.
 * A Warnable shows once it has been unhealthy for its visible_after_s and none it depends on
 * is unhealthy. */
#ifndef SUBSCALE_HEALTH_H
#define SUBSCALE_HEALTH_H
#include "base/gotime.h"
#include "health/health_ids.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifndef UTS_OMIT_HEALTH
/* An unhealthy Warnable keeps its original BrokenSince. When a worker reports a failure,
 * since supplies its wall clock time. NULL uses this process's clock. */
void health_set_at(enum health_id id, const char *arg, const struct timespec *since);
/* Arguments in the order declared by the Warnable, for rows with multiple arguments. */
void health_set_args(enum health_id id, const char *const *args);
/* setHealthy. */
void health_clear(enum health_id id);
#else
static inline void health_set_at(enum health_id id, const char *arg, const struct timespec *since)
{
    (void)id;
    (void)arg;
    (void)since;
}
static inline void health_clear(enum health_id id)
{
    (void)id;
}
static inline void health_set_args(enum health_id id, const char *const *args)
{
    (void)id;
    (void)args;
}
#endif
/* Copies arg up to the Warnable's cap. NULL supplies no argument. */
static inline void health_set(enum health_id id, const char *arg)
{
    health_set_at(id, arg, NULL);
}
static inline void health_set_if(enum health_id id, int unhealthy)
{
    if (unhealthy)
        health_set(id, NULL);
    else
        health_clear(id);
}
/* Unhealthy with arg, or healthy when arg is NULL. */
static inline void health_update(enum health_id id, const char *arg)
{
    if (arg)
        health_set(id, arg);
    else
        health_clear(id);
}

/* Queries, built with the health feature only. */
extern const struct health_warnable health_warnables[HEALTH_COUNT];
/* The Warnable is unhealthy even when its warning is hidden. */
int health_is_unhealthy(enum health_id id);
/* The Warnables shown now, as bits by id. */
uint64_t health_visible(void);
/* Writes id's text with its argument to out (HEALTH_TEXT_MAX bytes); returns the length. */
size_t health_text(enum health_id id, char out[HEALTH_TEXT_MAX]);
/* The argument and BrokenSince of an unhealthy Warnable. */
const char *health_arg_at(enum health_id id, unsigned index);
static inline const char *health_arg(enum health_id id)
{
    return health_arg_at(id, 0);
}
const struct gotime *health_since(enum health_id id);
/* changed runs from the loop after the shown Warnables or their arguments change. */
void health_watch(void (*changed)(void));
/* Schedule a publication after a control warning changes. */
void health_control_changed(void);
/* Runs changed now if a change is pending, instead of from the loop. */
void health_publish(void);
#endif

/* Per-service transfer counters exported through user metrics. */
#ifndef SUBSCALE_METRICS_SERVE_H
#define SUBSCALE_METRICS_SERVE_H
#include <stddef.h>
#include <sys/types.h>

enum metrics_serve_direction {
    METRICS_SERVE_INBOUND,
    METRICS_SERVE_OUTBOUND
};
#if !defined UTS_OMIT_SERVE && !defined UTS_OMIT_USERMETRICS
void metrics_serve_count(const char *service, enum metrics_serve_direction dir, ssize_t bytes);
/* Drop removed services and use configured to decide which names may start a series. */
void metrics_serve_retain(int (*configured)(const char *service));
size_t metrics_serve_write(char *out, size_t cap);
#else
static inline void metrics_serve_count(const char *service, enum metrics_serve_direction dir,
                                       ssize_t bytes)
{
    (void)service;
    (void)dir;
    (void)bytes;
}
static inline size_t metrics_serve_write(char *out, size_t cap)
{
    (void)out;
    (void)cap;
    return 0;
}
static inline void metrics_serve_retain(int (*configured)(const char *service))
{
    (void)configured;
}
#endif
#endif

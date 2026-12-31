/* Private to metrics.c and metrics_logtail.c: the client metrics in registry order, the
 * fixed ones first and then each uploaded one. */
#ifndef SUBSCALE_METRICS_INTERNAL_H
#define SUBSCALE_METRICS_INTERNAL_H
#include "metrics/metrics.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

#ifndef UTS_OMIT_RELAYSERVER
enum {
    METRICS_RELAY_CLIENT_COUNT = 11
};
const char *metrics_relay_client_name(size_t index);
uint64_t metrics_relay_client_value(size_t index, int *gauge);
size_t metrics_relay_user(char *out, size_t cap);
#else
enum {
    METRICS_RELAY_CLIENT_COUNT = 0
};
static inline const char *metrics_relay_client_name(size_t index)
{
    (void)index;
    return NULL;
}
static inline uint64_t metrics_relay_client_value(size_t index, int *gauge)
{
    (void)index;
    (void)gauge;
    return 0;
}
static inline size_t metrics_relay_user(char *out, size_t cap)
{
    (void)out;
    (void)cap;
    return 0;
}
#endif

enum {
    METRICS_UPLOAD_MAX = 32,       /* uploaded client metrics */
    METRICS_CUSTOM_MTU_SLOTS = 16, /* distinct successful explicitly sized probes */
#ifndef UTS_OMIT_PORTMAPPER
    METRICS_UPNP_SLOTS = 16, /* distinct SOAP fault codes per process */
#endif
    METRICS_MTU_START = METRIC_CLIENT_VALUES + METRICS_RELAY_CLIENT_COUNT,
    METRICS_CUSTOM_MTU_START = METRICS_MTU_START + TAILCFG_MTU_PROBE_COUNT,
    METRICS_UPNP_START = METRICS_CUSTOM_MTU_START + METRICS_CUSTOM_MTU_SLOTS,
    METRICS_FIXED_CLIENT_COUNT = METRICS_UPNP_START
#ifndef UTS_OMIT_PORTMAPPER
        + METRICS_UPNP_SLOTS
#endif
        ,
};
size_t metrics_client_count(void);
/* Client metric i's name, formatted into name for a per-path counter. */
const char *metrics_client_name(size_t i, char name[METRICS_NAME_MAX]);
/* Client metric i's value, and whether it is a gauge, for i below metrics_client_count(). */
uint64_t metrics_client_value(size_t i, int *gauge);
#endif

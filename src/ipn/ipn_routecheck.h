/* Routecheck's background refresh and LocalAPI request lifecycle. */
#ifndef SUBSCALE_IPN_ROUTECHECK_H
#define SUBSCALE_IPN_ROUTECHECK_H
#include <stdint.h>
struct netmap;

#ifndef UTS_OMIT_ROUTECHECK
enum {
    ROUTECHECK_TIMEOUT_MS = 5000,
    ROUTECHECK_TIMEOUT_MAX_MS = 60000,
    ROUTECHECK_PARALLEL = 5
};

struct ipn_routecheck_request {
    struct ipn_routecheck_request *next;
    void (*done)(struct ipn_routecheck_request *, const char *error);
    uint64_t timeout_ms;
};

void ipn_routecheck_init(void);
void ipn_routecheck_reset(void);
void ipn_routecheck_shutdown(void);
void ipn_routecheck_netmap(const struct netmap *map);
int ipn_routecheck_reachable(int64_t id);
int ipn_routecheck_registered(void);
int ipn_routecheck_available(void);
int ipn_routecheck_enabled(void);
/* Pins the cached report until the streaming reader releases it. */
int ipn_routecheck_hold_report(void);
void ipn_routecheck_release_report(void);
struct json_w;
void ipn_routecheck_report(struct json_w *w);
void ipn_routecheck_refresh(struct ipn_routecheck_request *req);
void ipn_routecheck_cancel(struct ipn_routecheck_request *req);
#else
static inline void ipn_routecheck_init(void)
{
}
static inline void ipn_routecheck_reset(void)
{
}
static inline void ipn_routecheck_shutdown(void)
{
}
static inline void ipn_routecheck_netmap(const struct netmap *map)
{
    (void)map;
}
static inline int ipn_routecheck_enabled(void)
{
    return 0;
}
static inline int ipn_routecheck_reachable(int64_t id)
{
    (void)id;
    return 0;
}
#endif
#endif

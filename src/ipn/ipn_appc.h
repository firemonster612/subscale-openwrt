/* App connector lifecycle and the PeerAPI DNS observation hook. */
#ifndef SUBSCALE_IPN_APPC_H
#define SUBSCALE_IPN_APPC_H
#include <stddef.h>
#include <stdint.h>
struct netmap;
struct json_w;
#ifndef UTS_OMIT_APPCONNECTORS
void ipn_appc_reset(void);
void ipn_appc_reconfig(const struct netmap *map);
void ipn_appc_clear_routes(void);
int ipn_appc_offering(void);
void ipn_appc_observe(const uint8_t *msg, size_t len);
/* Write the saved RouteInfo or return the state error for LocalAPI. */
const char *ipn_appc_route_info(struct json_w *w);
/* Write the current C2NAppConnectorDomainRoutesResponse. */
void ipn_appc_domain_routes(struct json_w *w);
#else
static inline void ipn_appc_reset(void)
{
}
static inline void ipn_appc_reconfig(const struct netmap *map)
{
    (void)map;
}
static inline void ipn_appc_clear_routes(void)
{
}
static inline int ipn_appc_offering(void)
{
    return 0;
}
static inline void ipn_appc_observe(const uint8_t *msg, size_t len)
{
    (void)msg;
    (void)len;
}
#endif
#endif

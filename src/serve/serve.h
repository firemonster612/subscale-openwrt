/* Tailnet TCPForward listeners and their bounded connection pool. */
#ifndef SUBSCALE_SERVE_H
#define SUBSCALE_SERVE_H
#include "serveconfig/serve_config.h"

struct netmap;
struct conn;
struct netaddr;
/* Reconcile every config/netmap change; NULL map retires listeners and streams.
 * The validated config bytes remain borrowed until the next call. */
void serve_apply(const struct netmap *map, struct serve_view config);
/* Reconcile the netstack VIPs and listeners approved in map. Returns 1 when the
 * registered VIP addresses change. */
typedef int serve_vip_advertised(const char *service);
int serve_vip_apply(const struct netmap *map, struct serve_view config,
                    serve_vip_advertised *advertised);
/* Storage for a Funnel stream to target ("host:port") from the internet client src,
 * as HandleIngressTCPConn: NULL unless AllowFunnel enables target, its port has a
 * handler, and Funnel's slot limits admit src. Attach it with conn_move. */
struct conn *serve_ingress(const char *target, const struct netaddr *src);
#endif

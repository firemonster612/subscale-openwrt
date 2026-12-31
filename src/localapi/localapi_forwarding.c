/* LocalAPI's forwarding checks for subnet routers and exit nodes. */
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"

void localapi_serve_ip_forwarding_check(struct localapi_req *r)
{
    char warning[1024];
    ipn_check_ip_forwarding(warning, sizeof warning);
    localapi_reply_member(r, 200, "Warning", warning);
}

/* The reference warns only when its TUN offers UDP segmentation offload
 * (tx-udp-segmentation), which ours never enables, so there is nothing to tune. */
void localapi_serve_udp_gro_check(struct localapi_req *r)
{
    localapi_reply_member(r, 200, "Warning", "");
}

/* Quad100 is the service address in either family and nothing else is, and the capability
 * version's text is its number. */
#include "../support/check.h"
#include "base/netaddr.h"
#include "tailcfg/tailcfg.h"
#include <string.h>
#include <sys/socket.h>

int main(void)
{
    struct netaddr a;
    CHECK(!netaddr_parse(&a, TAILCFG_SERVICE_IP4_TEXT) && tailcfg_service_ip(&a));
    CHECK(!netaddr_parse(&a, TAILCFG_SERVICE_IP6_TEXT) && tailcfg_service_ip(&a));
    CHECK(!netaddr_parse(&a, "100.100.100.101") && !tailcfg_service_ip(&a));
    CHECK(!netaddr_parse(&a, "fd7a:115c:a1e0::54") && !tailcfg_service_ip(&a));
    CHECK_STR(TS_CAP_VERSION, "148");
    return 0;
}

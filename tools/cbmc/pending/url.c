/* URLs in UPnP replies from any device on the LAN: portmap_root_url on an SSDP Location and
 * portmap_url on a controlURL relative to it, each any string of at most 24 bytes. 24 bytes
 * hold "http://" with a numeric host and port and a path with dot segments, or a relative
 * reference with a query and fragment.
 * cbmc-sources: src/portmap/portmap_url.c src/base/url.c src/base/netaddr.c src/base/parse.c
 * cbmc-sources: src/base/hex.c src/base/fmt.c
 * cbmc-flags: --unwind 26
 */
#include "../cbmc.h"
#include "portmap/portmap_igd.h"
#include <string.h>

enum {
    MAX = 24
};

void harness(void)
{
    size_t n;
    const char *location = cbmc_string(MAX, &n);
    struct portmap_url base, url;
    if (portmap_root_url(&base, location))
        return;
    __CPROVER_assert(strlen(base.host) < sizeof base.host && strlen(base.path) < sizeof base.path,
                     "the root URL's fields are strings");
    const char *control = cbmc_string(MAX, &n);
    if (!portmap_url(&url, control, &base))
        __CPROVER_assert(strlen(url.host) < sizeof url.host && strlen(url.path) < sizeof url.path,
                         "the control URL's fields are strings");
}

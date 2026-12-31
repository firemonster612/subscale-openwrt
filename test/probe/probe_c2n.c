/* c2n request parsing, routing and response encoding probe. */
#include "control/control.h"
#include "localapi/localapi.h"
#include "probe.h"
#include <string.h>

void probe_c2n_request(const struct probe_req *r)
{
    size_t n;
    const uint8_t *p = probe_field(r, "hex", &n);
    static uint8_t request[CONTROL_PING_PAYLOAD];
    if (!p || n > sizeof request) {
        probe_err("invalid");
        return;
    }
    memcpy(request, p, n);
    const struct ipn_c2n_reply out = localapi_c2n(request, n);
    if (!out.body || out.read)
        probe_err("invalid");
    else
        probe_hex((const uint8_t *)out.body, out.len);
    localapi_c2n_release();
}

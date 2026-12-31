/* Share the userspace forwarders' bounded flow tables between clients. */
#include "base/netaddr.h"
#include "engine/engine_internal.h"
#include <stdint.h>

static uint32_t engine_forward_clock;

uint32_t engine_forward_born(void)
{
    return ++engine_forward_clock;
}
unsigned engine_forward_held(unsigned n, engine_forward_flow_fn *flow, const struct netaddr *client)
{
    unsigned held = 0;
    struct netaddr src;
    uint32_t born;
    for (unsigned i = 0; i < n; i++)
        held += flow(i, &src, &born) && netaddr_ip_equal(&src, client);
    return held;
}
int engine_forward_victim(unsigned n, engine_forward_flow_fn *flow, const struct netaddr *client)
{
    /* The victim's client must hold two more than client, or eviction would only swap them. */
    unsigned most = engine_forward_held(n, flow, client) + 1;
    uint32_t oldest = 0;
    int victim = -1;
    struct netaddr src;
    uint32_t born;
    for (unsigned i = 0; i < n; i++) {
        if (!flow(i, &src, &born))
            continue;
        unsigned held = engine_forward_held(n, flow, &src);
        /* Ages count back from the clock, so a wrapped clock still orders them. */
        uint32_t age = engine_forward_clock - born;
        if (held > most || (held == most && victim >= 0 && age > oldest)) {
            most = held;
            oldest = age;
            victim = (int)i;
        }
    }
    return victim;
}

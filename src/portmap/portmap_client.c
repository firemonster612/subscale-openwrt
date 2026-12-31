/* The normal portmapper client and its shared probe subscriber. */
#include "base/loop.h"
#include "base/netaddr.h"
#include "portmap/portmap.h"
#include "portmap/portmap_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

static struct portmap_state mapper;
static uint8_t upnp_disabled;

int portmap_start(uint16_t port, portmap_cb cb)
{
    return portmap_start_state(&mapper, port, cb, NULL);
}

void portmap_stop(void)
{
    portmap_stop_state(&mapper);
}

struct portmap_probe portmap_probe_result(void)
{
    return mapper.probe;
}
int portmap_probe_gateway(struct netaddr *gateway, struct netaddr *self)
{
    *gateway = mapper.gateway;
    *self = mapper.self;
    return gateway->family && self->family;
}
void portmap_probe_start(portmap_probe_cb cb)
{
    struct portmap_state *p = &mapper;
    p->probe_cb = cb;
    if (!portmap_running(p))
        portmap_probe_complete(p, ECANCELED);
    else if (p->phase == PORTMAP_WAIT) {
        if (p->lease.live)
            p->probe_resume_at = p->timer.when;
        portmap_discover(p);
    } else if (p->phase != PORTMAP_ROUTE && p->phase != PORTMAP_PROBE)
        portmap_probe_complete(p, 0);
}
void portmap_network_change(void)
{
    struct portmap_state *p = &mapper;
    if (!portmap_running(p))
        return;
    int error = portmap_route_lookup(p);
    if (error) {
        portmap_complete(p, error, 0);
        return;
    }
    if (p->phase == PORTMAP_RELEASE || !portmap_route_changed(p))
        return;
    portmap_close_fd(p);
    loop_timer_stop(&p->timer);
    portmap_enter(p, PORTMAP_ROUTE);
    portmap_route_ready(p);
}
void portmap_set_upnp_disabled(int disabled)
{
    upnp_disabled = disabled != 0;
}
unsigned portmap_protocols(const struct portmap_state *p)
{
    if (p->diagnostic)
        return p->diagnostic->protocols;
    return upnp_disabled ? PORTMAP_ALL & ~PORTMAP_UPNP : PORTMAP_ALL;
}
void portmap_network_down(void)
{
    struct portmap_state *p = &mapper;
    if (!portmap_running(p))
        return;
    portmap_withdraw(p);
    p->pmp_seen_at = p->pcp_seen_at = p->upnp_seen_at = p->discovered = 0;
    portmap_close_fd(p);
    loop_timer_stop(&p->timer);
    portmap_enter(p, PORTMAP_WAIT);
    portmap_probe_complete(p, ENETUNREACH);
}

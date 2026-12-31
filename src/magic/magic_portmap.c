/* The port mapper's lifecycle for magicsock: started on the bound port when a netcheck round
 * wants a mapping, restarted when that port changes, stopped with the identity, and drained
 * at shutdown; its external address goes into the next round's endpoints.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "netmap/netmap.h"
#include "portmap/portmap.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>

static struct {
    uint8_t active;   /* started and not yet confirmed stopped */
    uint8_t stopping; /* stop asked, ECANCELED not yet seen */
    uint8_t closing;  /* magic_portmap_close is draining the loop */
    uint16_t port;    /* the local port it maps */
    struct netaddr external;
} pm;

static void changed(int error, const struct netaddr *external)
{
    if (error == ECANCELED) {
        pm.active = pm.stopping = 0;
        if (pm.closing)
            loop_stop();
        else
            magic_restun("portmap-changed");
        return;
    }
    if (pm.stopping || !magic_identity()->have_key)
        return;
    struct netaddr a = external ? *external : (struct netaddr){0};
    if (netaddr_equal(&a, &pm.external))
        return;
    pm.external = a;
    magic_restun("portmap-changed");
}
/* magicsock's DisablePortMapper; a build without the port mapper is the same. */
int magic_portmap_disabled(void)
{
    return !UTS_HAS_PORTMAPPER || flag_env_bool("TS_DISABLE_PORTMAPPER");
}
enum magic_portmap_state magic_portmap_ensure(uint16_t port)
{
    const struct netmap *nm = magic_netmap();
    const struct nm_node *self = nm ? netmap_self(nm) : NULL;
    portmap_set_upnp_disabled(netmap_node_has_cap(nm, self, "debug-disable-upnp"));
    if (!pm.active) {
        pm.active = 1;
        pm.port = port;
        if (portmap_start(port, changed))
            pm.active = 0;
    }
    if (pm.stopping)
        return MAGIC_PORTMAP_STOPPING;
    return pm.active ? MAGIC_PORTMAP_READY : MAGIC_PORTMAP_FAILED;
}
struct netaddr magic_portmap_external(void)
{
    return pm.external;
}
void magic_portmap_stop(void)
{
    uint8_t active = pm.active;
    memset(&pm, 0, sizeof pm);
    if (active) {
        pm.active = pm.stopping = 1;
        portmap_stop();
    }
}
void magic_portmap_close(void)
{
    /* Close runs after the main loop. A UPnP delete needs its final TCP
     * events; its existing timer bounds how long shutdown can wait. */
    if (!pm.active)
        return;
    pm.closing = 1;
    (void)loop_run();
    pm.closing = 0;
}
void magic_portmap_link_change(const struct netlink_change *change)
{
    if (!change->any_up) {
        pm.external = (struct netaddr){0};
        portmap_network_down();
        return;
    }
    if (pm.active && pm.port != magic_socket_port(NETADDR_V4)) {
        pm.stopping = 1;
        pm.external = (struct netaddr){0};
        portmap_stop();
    } else if (pm.active)
        portmap_network_change();
}

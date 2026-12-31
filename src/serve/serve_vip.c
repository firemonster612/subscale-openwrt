/* Bind the ServeConfig service's TCP handlers to the addresses assigned by control.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netmap/netmap.h"
#include "netmap/netmap_vip.h"
#include "netstack/netstack.h"
#include "serve/serve.h"
#include "serve/serve_internal.h"
#include "serveconfig/serve_config.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static struct serve_vip_listener {
    struct conn_listener listener;
    unsigned vip;
} vip_listeners[CONN_LISTENERS_VIP];
_Static_assert(2 * SERVE_SERVICES_MAX * SERVE_TCP_MAX <= CONN_LISTENERS_VIP,
               "each configured dual-stack service can serve every port");

static struct {
    struct netstack_vip_entry ips[NETMAP_VIP_MAX];
    char names[SERVE_SERVICES_MAX][SERVE_KEY_MAX];
    uint8_t service[NETMAP_VIP_MAX]; /* name index plus one, or 0 for unconfigured */
    size_t count, services, listeners_end;
    bool logged_limit;
} vip;

static struct serve_view service_config(struct serve_view config, const char *service)
{
    return serve_config_member(serve_config_member(config, SERVE_FIELD_SERVICES), service);
}

struct serve_view serve_vip_web(struct serve_view config, const struct netmap *map,
                                const char *service, uint16_t port)
{
    char suffix[SERVE_KEY_MAX], hostport[SERVE_KEY_MAX];
    netmap_magic_dns_suffix(map, suffix, sizeof suffix);
    const char *label = strncmp(service, LIT("svc:")) ? service : service + 4;
    if (fmt(hostport, sizeof hostport, "%s.%s:%u", label, suffix, port) >= sizeof hostport)
        return (struct serve_view){0};
    struct serve_view svc = service_config(config, service);
    return serve_config_member(serve_config_member(svc, SERVE_FIELD_WEB), hostport);
}

static size_t find_ip(struct netaddr addr)
{
    addr.port = 0;
    for (size_t i = 0; i < vip.count; i++)
        if (netaddr_equal(&vip.ips[i].addr, &addr))
            return i;
    return vip.count;
}

static struct serve_view port_handler(struct serve_view config, const char *service, uint16_t port)
{
    char key[sizeof "65535"];
    fmt(key, sizeof key, "%u", port);
    struct serve_view svc = service_config(config, service);
    struct serve_view h = serve_config_member(serve_config_member(svc, SERVE_FIELD_TCP), key);
    return h.json && *h.json != 'n' ? h : (struct serve_view){0};
}

static const char *vip_name(size_t index)
{
    return vip.service[index] ? vip.names[vip.service[index] - 1] : NULL;
}

static struct conn *accept_vip(struct conn_listener *listener, const struct netaddr *peer)
{
    const struct serve_vip_listener *l =
        container_of(listener, struct serve_vip_listener, listener);
    if (l->vip >= vip.count)
        return NULL;
    struct serve_view config;
    if (!serve_current(&config))
        return NULL;
    const char *name = vip_name(l->vip);
    return serve_dispatch(listener, peer, 0, port_handler(config, name, listener->addr.port), name);
}

static void retire(struct serve_view config)
{
    for (size_t i = 0; i < vip.listeners_end; i++) {
        struct serve_vip_listener *l = &vip_listeners[i];
        if (!l->listener.addr.port)
            continue;
        size_t index = find_ip(l->listener.addr);
        const char *name = index == vip.count ? NULL : vip_name(index);
        if (!name || !port_handler(config, name, l->listener.addr.port).json) {
            conn_unlisten(&l->listener);
            l->listener.addr.port = 0;
        } else
            l->vip = (unsigned)index;
    }
    while (vip.listeners_end && !vip_listeners[vip.listeners_end - 1].listener.addr.port)
        vip.listeners_end--;
}

static void listen_port(size_t index, uint16_t port)
{
    struct netaddr addr = vip.ips[index].addr;
    addr.port = port;
    struct serve_vip_listener *free = NULL;
    for (size_t i = 0; i < vip.listeners_end; i++) {
        struct serve_vip_listener *l = &vip_listeners[i];
        if (!l->listener.addr.port && !free)
            free = l;
        else if (netaddr_equal(&l->listener.addr, &addr))
            return;
    }
    if (!free && vip.listeners_end < CONN_LISTENERS_VIP)
        free = &vip_listeners[vip.listeners_end];
    if (!free)
        return;
    free->listener =
        (struct conn_listener){.addr = addr, .mode = CONN_LISTEN_NETSTACK, .accept = accept_vip};
    free->vip = (unsigned)index;
    if (conn_listen(&free->listener))
        free->listener.addr.port = 0;
    else if (free == &vip_listeners[vip.listeners_end])
        vip.listeners_end++;
}

struct serve_vip_load {
    serve_vip_advertised *advertised;
    bool configured, overflow;
};

static unsigned service_index(const char *name)
{
    for (size_t i = 0; i < vip.services; i++)
        if (!strcmp(name, vip.names[i]))
            return (unsigned)i + 1;
    return 0;
}

static void add_ip(void *ctx, const char *name, const struct netaddr *ip)
{
    struct serve_vip_load *load = ctx;
    unsigned service = service_index(name);
    if ((service != 0) != load->configured || find_ip(*ip) != vip.count)
        return;
    if (vip.count == NETMAP_VIP_MAX) {
        load->overflow = true;
        return;
    }
    unsigned flags = NETSTACK_VIP_PRESENT;
    if (load->advertised(name))
        flags |= NETSTACK_VIP_ACTIVE;
    vip.ips[vip.count] = (struct netstack_vip_entry){.addr = *ip, .flags = flags};
    vip.service[vip.count++] = (uint8_t)service;
}

int serve_vip_apply(const struct netmap *map, struct serve_view config,
                    serve_vip_advertised *advertised)
{
    size_t previous = vip.count;
    vip.count = 0;
    vip.services = 0;
    struct serve_view services = serve_config_member(config, SERVE_FIELD_SERVICES);
    size_t cursor = 0;
    while (vip.services < SERVE_SERVICES_MAX &&
           serve_config_next(services, &cursor, vip.names[vip.services]).json)
        vip.services++;
    struct serve_vip_load load = {.advertised = advertised, .configured = true};
    if (vip.services)
        netmap_vip_foreach(map, add_ip, &load);
    load.configured = false;
    netmap_vip_foreach(map, add_ip, &load);
    if (load.overflow && !vip.logged_limit) {
        log_printf("serve: too many assigned VIP addresses, keeping up to %u", NETMAP_VIP_MAX);
        vip.logged_limit = true;
    }
    if (!previous && !vip.count)
        return 0;
    retire(config);
    int changed = netstack_vip_replace(vip.ips, vip.count);
    for (size_t i = 0; i < vip.count; i++) {
        const char *name = vip_name(i);
        if (!name)
            continue;
        uint16_t ports[SERVE_TCP_MAX];
        size_t n = serve_config_ports(service_config(config, name), ports);
        for (size_t j = 0; j < n; j++)
            if (port_handler(config, name, ports[j]).json)
                listen_port(i, ports[j]);
    }
    return changed;
}

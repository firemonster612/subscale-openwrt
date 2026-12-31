/* Compile the Linux split-DNS policy and write resolve1's DNS and domains arguments.
 * Ported from Tailscale net/dns, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/netaddr.h"
#include "base/sd_bus.h"
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include "dns/dns_os_resolved_internal.h"
#include "tailcfg/tailcfg.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static const struct dns_resolver *next_resolver(const struct dns_config *c,
                                                struct dns_resolver_ref ref)
{
    const struct dns_resolver *r = dns_at(c, ref);
    while (r && r->doh_upgrade)
        r = dns_at(c, r->next);
    return r;
}

static bool same_bootstrap(const struct dns_config *c, const struct dns_resolver *a,
                           const struct dns_resolver *b)
{
    const struct dns_address *x = dns_at(c, a->bootstrap), *y = dns_at(c, b->bootstrap);
    while (x && y) {
        struct netaddr ip = dns_address_ip(x), other = dns_address_ip(y);
        if (!netaddr_ip_equal(&ip, &other))
            return false;
        x = dns_at(c, x->next);
        y = dns_at(c, y->next);
    }
    return x == y;
}

static bool same_resolvers(const struct dns_config *c, struct dns_resolver_ref a,
                           struct dns_resolver_ref b)
{
    const struct dns_resolver *x = next_resolver(c, a), *y = next_resolver(c, b);
    while (x && y) {
        if (strcmp(dns_str(c, x->addr), dns_str(c, y->addr)) != 0 || !same_bootstrap(c, x, y))
            return false;
        x = next_resolver(c, x->next);
        y = next_resolver(c, y->next);
    }
    return x == y;
}

static bool port53(const struct dns_config *c, const struct dns_resolver *r, struct netaddr *ip)
{
    return dns_resolver_ip(dns_str(c, r->addr), ip) && ip->port == 53;
}

static bool default_ips_only(const struct dns_config *c)
{
    if (c->routes.off || (!c->magic && c->resolvconf_host.off))
        return false;
    for (const struct dns_resolver *r = next_resolver(c, c->defaults); r;
         r = next_resolver(c, r->next)) {
        struct netaddr ip;
        if (!port53(c, r, &ip))
            return false;
    }
    return true;
}

static struct dns_resolver_ref single_resolver_set(const struct dns_config *c,
                                                   const struct dns_route *first)
{
    for (const struct dns_route *r = dns_at(c, first->next); r; r = dns_at(c, r->next))
        if (!same_resolvers(c, first->resolvers, r->resolvers))
            return (struct dns_resolver_ref){0};
    for (const struct dns_resolver *r = next_resolver(c, first->resolvers); r;
         r = next_resolver(c, r->next)) {
        struct netaddr ip;
        if (port53(c, r, &ip))
            return first->resolvers;
    }
    return (struct dns_resolver_ref){0};
}

struct dns_resolved_plan dns_resolved_plan(const struct dns_config *c)
{
    if (!c || c->accept_dns == DNS_ACCEPT_OFF)
        return (struct dns_resolved_plan){0};
    if (c->exit_dns_unavailable)
        return (struct dns_resolved_plan){.proxy = true};
    if (c->defaults.off) {
        if (default_ips_only(c))
            return (struct dns_resolved_plan){.servers = c->defaults};
        return (struct dns_resolved_plan){.proxy = true};
    }
    const struct dns_route *first = dns_at(c, c->routes);
    if (!first)
        return (struct dns_resolved_plan){0};
    struct dns_resolver_ref servers = single_resolver_set(c, first);
    return (struct dns_resolved_plan){.servers = servers, .split = true, .proxy = !servers.off};
}

static int append_server(sd_bus_message *msg, const struct netaddr *ip)
{
    const struct sd_bus_api *api = sd_bus_load();
    int ret = api->message_open_container(msg, 'r', "iay");
    if (ret >= 0)
        ret = api->message_append(msg, "i", (int32_t)ip->family);
    if (ret >= 0)
        ret = api->message_append_array(msg, 'y', ip->ip, netaddr_ip_len(ip->family));
    return ret < 0 ? ret : api->message_close_container(msg);
}

static int service_servers(sd_bus_message *msg, const struct dns_config *c)
{
    static const struct netaddr service4 = {.family = AF_INET, .ip = TAILCFG_SERVICE_IP4};
    static const struct netaddr service6 = {.family = AF_INET6, .ip = TAILCFG_SERVICE_IP6};
    const struct dns_host *self = dns_at(c, c->resolvconf_host);
    bool have4 = false, have6 = false;
    if (self)
        for (const struct dns_address *a = dns_at(c, self->addresses); a; a = dns_at(c, a->next)) {
            have4 |= a->family == AF_INET;
            have6 |= a->family == AF_INET6;
        }
    if (have6 && !have4)
        return append_server(msg, &service6);
    int ret = append_server(msg, &service4);
    return ret < 0 || c->accept_dns == DNS_ACCEPT_IPV4_ONLY ? ret : append_server(msg, &service6);
}

int dns_resolved_servers(sd_bus_message *msg, const struct dns_config *c,
                         struct dns_resolved_plan plan)
{
    if (plan.proxy)
        return service_servers(msg, c);
    if (!plan.servers.off)
        return 0;
    for (const struct dns_resolver *r = next_resolver(c, plan.servers); r;
         r = next_resolver(c, r->next)) {
        struct netaddr ip;
        if (port53(c, r, &ip)) {
            int ret = append_server(msg, &ip);
            if (ret < 0)
                return ret;
        }
    }
    return 0;
}

static int append_domain(sd_bus_message *msg, const char *domain, int routing)
{
    return sd_bus_load()->message_append(msg, "(sb)", domain, routing);
}

static bool earlier_search(const struct dns_config *c, const struct dns_search *stop,
                           const char *name)
{
    for (const struct dns_search *s = dns_at(c, c->search); s && s != stop; s = dns_at(c, s->next))
        if (!strcmp(dns_str(c, s->name), name))
            return true;
    return false;
}

static bool reverse_domain(const char *name)
{
    size_t n = strlen(name);
    return n >= sizeof ".arpa." - 1 && !strcmp(name + n - (sizeof ".arpa." - 1), ".arpa.");
}

/* Sorted as Config.matchDomains orders them. Walk the bounded arena without a sort buffer. */
static const char *next_domain(const struct dns_config *c, const char *after)
{
    const char *first = NULL;
    for (const struct dns_route *r = dns_at(c, c->routes); r; r = dns_at(c, r->next)) {
        const char *name = dns_str(c, r->name);
        if (strcmp(name, after) > 0 && (!first || strcmp(name, first) < 0))
            first = name;
    }
    return first;
}

int dns_resolved_domains(sd_bus_message *msg, const struct dns_config *c,
                         struct dns_resolved_plan plan, bool without_reverse)
{
    if (!c || c->accept_dns == DNS_ACCEPT_OFF)
        return 0;
    for (const struct dns_search *s = dns_at(c, c->search); s; s = dns_at(c, s->next)) {
        const char *name = dns_str(c, s->name);
        if (earlier_search(c, s, name) || (without_reverse && reverse_domain(name)))
            continue;
        int ret = append_domain(msg, name, 0);
        if (ret < 0)
            return ret;
    }
    if (!plan.split)
        return plan.proxy || plan.servers.off ? append_domain(msg, ".", 1) : 0;
    for (const char *name = next_domain(c, ""); name; name = next_domain(c, name)) {
        if (earlier_search(c, NULL, name) || (without_reverse && reverse_domain(name)))
            continue;
        int ret = append_domain(msg, name, 1);
        if (ret < 0)
            return ret;
    }
    return 0;
}

/* The routetable check: every route of every table, as net/routetable formats a RouteEntry
 * with its RouteEntryLinux.
 * After doctor/routetable and net/routetable, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "doctor/doctor.h"
#include "doctor/doctor_internal.h"
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* One route's fields, as netlink.Route holds them. */
struct route {
    struct netaddr dst, gateway, src;
    unsigned dst_bits, oif, iif, priority, table;
    uint8_t family, type, protocol, scope, has_dst;
};

/* Appends ", <name>: <value>" or the first text to out, which holds `size` bytes. */
static size_t add(char *out, size_t used, size_t size, const char *name, const char *value)
{
    if (used >= size)
        return used;
    return used + fmt(out + used, size - used, ", %s: %s", name, value);
}

/* A name from a code table, or the number as strconv.Itoa spells it. */
static const char *named(char *out, size_t cap, unsigned v, const uint8_t *codes,
                         const char *const *names, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (codes[i] == v)
            return names[i];
    fmt(out, cap, "%u", v);
    return out;
}
static const char *type_name(char *out, size_t cap, unsigned v)
{
    static const uint8_t codes[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    static const char *const names[] = {"none",     "unicast",   "local",     "broadcast",
                                        "anycast",  "multicast", "blackhole", "unreachable",
                                        "prohibit", "throw",     "nat",       "xresolve"};
    return named(out, cap, v, codes, names, sizeof codes);
}
static const char *proto_name(char *out, size_t cap, unsigned v)
{
    static const uint8_t codes[] = {42, 186, 12,  3, 16, 13,  192, 8, 187, 2, 17,
                                    10, 15,  188, 9, 1,  189, 4,   0, 14,  11};
    static const char *const names[] = {
        "babel", "bgp",      "bird",   "boot",    "dhcp",   "dnrouted", "eigrp",
        "gated", "isis",     "kernel", "mrouted", "mrt",    "ntk",      "ospf",
        "ra",    "redirect", "rip",    "static",  "unspec", "xorp",     "zebra"};
    return named(out, cap, v, codes, names, sizeof codes);
}
static const char *table_name(char *out, size_t cap, unsigned v)
{
    static const uint8_t codes[] = {RT_TABLE_DEFAULT, RT_TABLE_MAIN, RT_TABLE_LOCAL};
    static const char *const names[] = {"default", "main", "local"};
    return v > 255 ? (fmt(out, cap, "%u", v), out) : named(out, cap, v, codes, names, sizeof codes);
}
static const char *scope_name(char *out, size_t cap, unsigned v)
{
    static const uint8_t codes[] = {0, 255, 254, 253, 200};
    static const char *const names[] = {"global", "nowhere", "host", "link", "site"};
    return named(out, cap, v, codes, names, sizeof codes);
}

static void addr_text(const struct netaddr *a, char out[NETADDR_TEXT_MAX])
{
    if (netaddr_format(a, out, NETADDR_TEXT_MAX))
        out[0] = 0;
}

/* RouteEntry.Format with RouteEntryLinux as Sys. */
static void format(const struct route *r, char *out, size_t size)
{
    static const char *const kinds[] = {"unspecified", NULL, "local",
                                        "broadcast",   NULL, "multicast"};
    char a[NETADDR_TEXT_MAX], prefix[NETADDR_PREFIX_TEXT_MAX], name[IF_NAMESIZE + 8], num[16];
    size_t n = fmt(out, size, "{Family: IPv%c", r->family == AF_INET ? '4' : '6');
    if (r->type != RTN_UNICAST)
        n = add(out, n, size, "Type",
                r->type <= RTN_MULTICAST && kinds[r->type] ? kinds[r->type] : "other");
    struct netaddr dst = r->dst;
    if (!r->has_dst)
        dst = (struct netaddr){.family = r->family};
    addr_text(&dst, a);
    fmt(prefix, sizeof prefix, "%s/%u", a, r->has_dst ? r->dst_bits : 0);
    n = add(out, n, size, "Dst", prefix);
    if (r->gateway.family) {
        addr_text(&r->gateway, a);
        n = add(out, n, size, "Gateway", a);
    }
    if (r->oif && if_indextoname(r->oif, name))
        n = add(out, n, size, "Interface", name);
    else if (r->oif)
        n = add(out, n, size, "Interface", (fmt(name, sizeof name, "link#%u", r->oif), name));
    n += n < size ? fmt(out + n, size - n, ", Sys: {Type: %s", type_name(num, sizeof num, r->type))
                  : 0;
    if (r->table != RT_TABLE_MAIN)
        n = add(out, n, size, "Table", table_name(num, sizeof num, r->table));
    if (r->protocol != RTPROT_BOOT)
        n = add(out, n, size, "Proto", proto_name(num, sizeof num, r->protocol));
    if (r->src.family) {
        addr_text(&r->src, a);
        n = add(out, n, size, "Src", a);
    }
    if (r->priority)
        n = add(out, n, size, "Priority", (fmt(num, sizeof num, "%u", r->priority), num));
    if (r->scope)
        n = add(out, n, size, "Scope", scope_name(num, sizeof num, r->scope));
    if (r->iif && if_indextoname(r->iif, name))
        n = add(out, n, size, "InputInterfaceName", name);
    else if (r->iif)
        n = add(out, n, size, "InputInterfaceIdx", (fmt(num, sizeof num, "%u", r->iif), num));
    if (n < size)
        fmt(out + n, size - n, "}}");
}

static void attr_addr(struct netaddr *a, const struct rtattr *attr)
{
    size_t len = RTA_PAYLOAD(attr);
    if (len != 4 && len != 16)
        return;
    a->family = len == 4 ? AF_INET : AF_INET6;
    memcpy(a->ip, RTA_DATA(attr), len);
}

struct dump {
    const struct doctor_log *log;
    unsigned *count;
};
/* RouteListFiltered with a table filter of zero: IPv4 and IPv6 routes of every table,
 * without cloned (cache) routes. */
static int visit(struct nlmsghdr *h, void *ctx)
{
    struct dump *d = ctx;
    const struct rtmsg *msg = NLMSG_DATA(h);
    if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof *msg) ||
        *d->count >= DOCTOR_ROUTES_MAX || (msg->rtm_flags & RTM_F_CLONED) ||
        (msg->rtm_family != AF_INET && msg->rtm_family != AF_INET6))
        return 0;
    struct route r = {.family = msg->rtm_family,
                      .type = msg->rtm_type,
                      .protocol = msg->rtm_protocol,
                      .scope = msg->rtm_scope,
                      .table = msg->rtm_table,
                      .dst_bits = msg->rtm_dst_len};
    size_t left;
    for (const struct rtattr *a = netlink_attrs(h, sizeof *msg, &left); RTA_OK(a, left);
         a = RTA_NEXT(a, left)) {
        uint32_t v = 0;
        if (RTA_PAYLOAD(a) >= 4)
            memcpy(&v, RTA_DATA(a), 4);
        switch (a->rta_type) {
        case RTA_DST:
            attr_addr(&r.dst, a);
            r.has_dst = r.dst.family != 0;
            break;
        case RTA_GATEWAY:
            attr_addr(&r.gateway, a);
            break;
        case RTA_PREFSRC:
            attr_addr(&r.src, a);
            break;
        case RTA_OIF:
            r.oif = v;
            break;
        case RTA_IIF:
            r.iif = v;
            break;
        case RTA_PRIORITY:
            r.priority = v;
            break;
        case RTA_TABLE:
            r.table = v;
            break;
        default:
            break;
        }
    }
    char line[LOG_LINE_MAX];
    format(&r, line, sizeof line);
    doctor_printf(d->log, "%s", line);
    ++*d->count;
    return 0;
}

enum doctor_progress doctor_routes_step(struct netlink_cursor *c, unsigned *count,
                                        const struct doctor_log *l, int *error)
{
    *error = 0;
    if (c->fd < 0) {
        *error = netlink_cursor_open(c, RTM_GETROUTE, sizeof(struct rtmsg));
        if (*error)
            return DOCTOR_DONE;
    }
    struct dump d = {l, count};
    int result = netlink_cursor_step(c, DOCTOR_STEP_LINES, visit, &d);
    if (result == EINPROGRESS && *count < DOCTOR_ROUTES_MAX)
        return DOCTOR_MORE;
    netlink_cursor_close(c);
    *error = result == EINPROGRESS ? 0 : result;
    return DOCTOR_DONE;
}

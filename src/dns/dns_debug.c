/* DNS diagnostics through the active MagicDNS resolver and underlying OS configuration.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "dns/dns_debug.h"
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_internal.h"
#include "dns/dns_os.h"
#include "dns/dns_resolvconf.h"
#include "metrics/metrics.h"
#include "proto/json_write.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

struct osconfig_array {
    struct json_w *w;
    bool nameservers;
};

static int osconfig_value(void *ctx, const char *value, const struct dns_resolvconf_server *server)
{
    struct osconfig_array *a = ctx;
    if ((server != NULL) != a->nameservers)
        return 0;
    char address[DNSMSG_NAME_MAX + sizeof "nameserver "];
    if (server) {
        if (netaddr_format(&server->addr, address, sizeof address))
            return 0;
        size_t n = strlen(address);
        if (server->zone &&
            fmt(address + n, sizeof address - n, "%%%s", server->zone) >= sizeof address - n)
            return 0;
        json_str(a->w, address, strlen(address));
    } else {
        size_t n = strlen(value);
        json_str(a->w, value, n - (n && value[n - 1] == '.'));
    }
    return 0;
}

static void osconfig_values(struct json_w *w, const char *text, bool nameservers)
{
    struct osconfig_array a = {.w = w, .nameservers = nameservers};
    while (*text) {
        char line[DNSMSG_NAME_MAX + sizeof "nameserver " + 1];
        size_t len = strcspn(text, "\n");
        if (len < sizeof line) {
            memcpy(line, text, len);
            line[len] = 0;
            (void)dns_resolvconf_parse_line(line, osconfig_value, &a);
        }
        text += len + (text[len] != 0);
    }
}

const char *dns_debug_osconfig(struct json_w *w)
{
    int resolved = dns_os_probe_resolved();
    if (resolved > 0)
        return DNS_OSCONFIG_UNSUPPORTED;
    char text[4096];
    if (resolved < 0 || dns_os_base(text, sizeof text) < 0)
        return errno == ENOTSUP ? DNS_OSCONFIG_UNSUPPORTED : go_errno_text(errno);
    json_obj(w);
    static const char *const fields[] = {"Nameservers", "SearchDomains", "MatchDomains"};
    for (unsigned i = 0; i < 3; i++) {
        json_key(w, fields[i]);
        json_arr(w);
        if (i < 2)
            osconfig_values(w, text, i == 0);
        json_arr_end(w);
    }
    json_obj_end(w);
    return NULL;
}

static const struct dns_resolver *debug_resolvers(const struct dns_config *c, const char *name)
{
    if (!c)
        return NULL;
    if (*name == '.')
        name++;
    char fqdn[256];
    fmt(fqdn, sizeof fqdn, "%s%s", name, *name && name[strlen(name) - 1] == '.' ? "" : ".");
    ascii_lower_in_place(fqdn);
    return dns_at(c, dns_route_resolvers(c, fqdn).resolvers);
}

void dns_debug_resolvers(struct json_w *w, const char *name)
{
    const struct dns_config *c = dns_os_config();
    json_arr(w);
    for (const struct dns_resolver *r = debug_resolvers(c, name); r; r = dns_at(c, r->next)) {
        const char *address = dns_str(c, r->addr);
        char url[CONN25_DNS_URL_MAX];
        if (UTS_HAS_CONN25 && !strncmp(address, LIT(CONN25_DNS_SCHEME))) {
            if (conn25_dns_url(address + sizeof CONN25_DNS_SCHEME - 1, url))
                continue;
            address = url;
        }
        json_obj(w);
        if (*address)
            json_key_str(w, "Addr", address);
        if (r->bootstrap.off) {
            json_key(w, "BootstrapResolution");
            json_arr(w);
            for (const struct dns_address *a = dns_at(c, r->bootstrap); a; a = dns_at(c, a->next)) {
                struct netaddr ip = dns_address_ip(a);
                char text[64];
                netaddr_format(&ip, text, sizeof text);
                json_str(w, text, strlen(text));
            }
            json_arr_end(w);
        }
        if (r->use_with_exit)
            json_key_bool(w, "UseWithExitNode", 1);
        json_obj_end(w);
    }
    json_arr_end(w);
}

void dns_debug_timeout(char *out, size_t cap, const char *name)
{
    const struct dns_config *c = dns_os_config();
    const struct dns_resolver *first = debug_resolvers(c, name);
    size_t len = fmt_copy(out, cap, "waiting for response or error from [");
    for (const struct dns_resolver *r = first; r && len < cap; r = dns_at(c, r->next))
        len += fmt(out + len, cap - len, "%s%s", r == first ? "" : " ", dns_str(c, r->addr));
    if (len < cap)
        fmt_copy(out + len, cap - len, "]: context deadline exceeded");
}

const char *dns_debug_query(const char *name, unsigned type, struct dns_fwd_completion completion)
{
    if (*name == '.')
        name++;
    if (strcmp(name, ".") == 0)
        name++;
    uint16_t id;
    random_bytes(&id, sizeof id);
    uint8_t query[DNSMSG_QUERY_MAX], answer[DNS_FWD_PACKET];
    size_t n = dnsmsg_query(query, id, name, type);
    if (!n) {
        /* dnsmessage.Builder drops the unencodable question and keeps the header. */
        put_be16(query + 4, 0);
        n = DNSMSG_HEADER;
    }
    struct dns_config c;
    const struct dns_config *active = dns_os_config();
    uint32_t empty;
    if (active && active->mem)
        c = *active;
    else
        (void)dns_config_init(&c, &empty, sizeof empty);
    c.now = (uint32_t)time(NULL);
    struct dns_forward route;
    metric_inc(DNS_LOCAL);
    int result = dns_query(&c, query, n, answer, sizeof answer, &route);
    if (result > 0) {
        answer[2] &= (uint8_t)~(DNSMSG_FLAG_TC >> 8);
        completion.done(completion.ctx, answer, (size_t)result);
        return NULL;
    }
    if (result == DNS_FORWARD &&
        !dns_fwd_start(active ? active : &c, &route, query, n, DNS_FWD_TCP, completion))
        return NULL;
    return "request queue full";
}

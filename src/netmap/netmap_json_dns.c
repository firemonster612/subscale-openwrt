/* tailcfg.DNSConfig JSON, with Go's field and map-key order.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "proto/json_write.h"
#include <string.h>

static void resolvers(struct json_w *w, const struct netmap *m, struct nm_resolver_list list)
{
    if (!list.first.off && !list.nonnil) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (const struct nm_resolver *r = netmap_first(m, list); r; r = netmap_next(m, r)) {
        json_obj(w);
        if (r->addr.len)
            json_key_str(w, "Addr", netmap_string(m, r->addr));
        if (r->bootstrap.first.off) {
            json_key(w, "BootstrapResolution");
            netmap_json_prefixes(w, m, r->bootstrap, NETMAP_PREFIX_BARE);
        }
        if (r->use_with_exit)
            json_key_bool(w, "UseWithExitNode", 1);
        json_obj_end(w);
    }
    json_arr_end(w);
}
static void routes(struct json_w *w, const struct netmap *m, struct nm_route_list list)
{
    const char *after = NULL;
    json_obj(w);
    for (;;) {
        const struct nm_route *best = NULL;
        for (const struct nm_route *r = netmap_first(m, list); r; r = netmap_next(m, r)) {
            const char *name = netmap_string(m, r->domain);
            if ((!after || strcmp(name, after) > 0) &&
                (!best || strcmp(name, netmap_string(m, best->domain)) < 0))
                best = r;
        }
        if (!best)
            break;
        after = netmap_string(m, best->domain);
        json_key(w, after);
        resolvers(w, m, best->resolvers);
    }
    json_obj_end(w);
}
static void text_field(struct json_w *w, const struct netmap *m, const char *key,
                       struct nm_text_list list)
{
    if (list.first.off) {
        json_key(w, key);
        netmap_json_texts(w, m, list);
    }
}
void netmap_json_dns(struct json_w *w, const struct netmap *m, const struct nm_dns *dns)
{
    json_obj(w);
    if (!dns) {
        json_obj_end(w);
        return;
    }
    if (dns->resolvers.first.off) {
        json_key(w, "Resolvers");
        resolvers(w, m, dns->resolvers);
    }
    if (dns->routes.first.off) {
        json_key(w, "Routes");
        routes(w, m, dns->routes);
    }
    if (dns->fallback.first.off) {
        json_key(w, "FallbackResolvers");
        resolvers(w, m, dns->fallback);
    }
    text_field(w, m, "Domains", dns->domains);
    if (dns->proxied)
        json_key_bool(w, "Proxied", 1);
    if (dns->nameservers.first.off) {
        json_key(w, "Nameservers");
        netmap_json_prefixes(w, m, dns->nameservers, NETMAP_PREFIX_BARE);
    }
    text_field(w, m, "CertDomains", dns->cert_domains);
    if (dns->extra_records.first.off) {
        json_key(w, "ExtraRecords");
        json_arr(w);
        for (const struct nm_record *r = netmap_first(m, dns->extra_records); r;
             r = netmap_next(m, r)) {
            json_obj(w);
            json_key_str(w, "Name", netmap_string(m, r->name));
            if (r->type.len)
                json_key_str(w, "Type", netmap_string(m, r->type));
            json_key_str(w, "Value", netmap_string(m, r->value));
            json_obj_end(w);
        }
        json_arr_end(w);
    }
    text_field(w, m, "ExitNodeFilteredSet", dns->exit_filtered);
    if (dns->temp_url.len)
        json_key_str(w, "TempCorpIssue13969", netmap_string(m, dns->temp_url));
    json_obj_end(w);
}

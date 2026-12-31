/* Extract accessible Services from self's capability map.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "ipn/ipn.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <string.h>

void localapi_service_address(const struct netmap *m, const char *name, int family,
                              struct netaddr *out)
{
    const struct nm_node *self = netmap_self(m);
    size_t n, cursor = 0, len;
    const char *caps = netmap_node_cap(m, self, "service-host", &n);
    const char *mapping = caps ? json_value_item(caps, n, &cursor, &len) : NULL;
    memset(out, 0, sizeof *out);
    size_t unused;
    if (!mapping || json_value_item(caps, n, &cursor, &unused))
        return;
    const char *ips = json_value_member(mapping, len, name, &n), *value;
    cursor = 0;
    char text[64];
    while (ips && (value = json_value_item(ips, n, &cursor, &len))) {
        struct netaddr ip;
        if (!json_value_string(value, len, text, sizeof text) && !netaddr_parse(&ip, text) &&
            ip.family == family) {
            *out = ip;
            return;
        }
    }
}

void localapi_serve_services(struct localapi_req *r)
{
    const struct netmap *m = ipn_netmap();
    if (!m) {
        localapi_reply_error(r, 503, "no netmap");
        return;
    }
    const struct nm_node *self = netmap_self(m);
    const char *caps = self ? netmap_string(m, self->capmap) : "";
    size_t size = self ? self->capmap.len : 0;
    struct json_w w;
    localapi_json_init(&w);
    json_obj(&w);
    char after[128] = "";
    for (;;) {
        size_t cursor = 0, n, best_len = 0;
        const char *v, *best = NULL;
        char key[512], name[128], best_name[128] = "";
        while ((v = json_value_next(caps, size, &cursor, key, sizeof key, &n))) {
            if (strncmp(key, LIT("services/")) != 0 || !n || *v != '[')
                continue;
            size_t first = 0, len, name_len;
            const char *svc = json_value_item(v, n, &first, &len);
            const char *sn = svc ? json_value_member(svc, len, "Name", &name_len) : NULL;
            if (!sn || json_value_string(sn, name_len, name, sizeof name) ||
                strcmp(name, after) <= 0)
                continue;
            if (!best || strcmp(name, best_name) < 0) {
                best = svc;
                best_len = len;
                fmt_copy(best_name, sizeof best_name, name);
            }
        }
        if (!best)
            break;
        json_key(&w, best_name);
        json_raw(&w, best, best_len);
        fmt_copy(after, sizeof after, best_name);
    }
    json_obj_end(&w);
    localapi_reply_json(r, 200, &w);
}

/* tailcfg.DERPMap JSON, streamed a region at a time by LocalAPI.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_json.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

static void coordinate(struct json_w *w, const struct netmap *m, const char *key, struct nm_str s)
{
    const char *v = netmap_string(m, s);
    if (s.len && strspn(v, "-0.eE+") != s.len) {
        json_key(w, key);
        json_raw(w, v, s.len);
    }
}

static void derp_scalars(struct json_w *w, const struct netmap *m, const void *record,
                         const struct nm_layout *layout)
{
    for (unsigned i = 0; i < layout->count; i++) {
        const struct nm_field *field = &layout->fields[i];
        const void *value = (const uint8_t *)record + field->offset;
        switch (field->type) {
        case NETMAP_T_I64: {
            int64_t n = *(const int64_t *)value;
            if (n || field->json_required)
                json_key_i64(w, field->name, n);
            break;
        }
        case NETMAP_T_STRING: {
            struct nm_str s = *(const struct nm_str *)value;
            if (s.len || field->json_required)
                json_key_str(w, field->name, netmap_string(m, s));
            break;
        }
        case NETMAP_T_BOOL:
            if (*(const uint8_t *)value)
                json_key_bool(w, field->name, 1);
            break;
        case NETMAP_T_DECIMAL:
            coordinate(w, m, field->name, *(const struct nm_str *)value);
            break;
        default: /* Lists (Nodes) are written by the caller; a new scalar type needs a case here. */
            break;
        }
    }
}

void netmap_json_derp_region(struct json_w *w, const struct netmap *m,
                             const struct nm_region *region)
{
    json_obj(w);
    derp_scalars(w, m, region, &netmap_layouts[NETMAP_S_REGION]);
    json_key(w, "Nodes");
    if (!region->nodes.first.off && !region->nodes.nonnil)
        json_null(w);
    else {
        json_arr(w);
        for (const struct nm_derp_node *node = netmap_first(m, region->nodes); node;
             node = netmap_next(m, node)) {
            json_obj(w);
            derp_scalars(w, m, node, &netmap_layouts[NETMAP_S_DERPNODE]);
            json_obj_end(w);
        }
        json_arr_end(w);
    }
    json_obj_end(w);
}

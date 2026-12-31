/* Clone and compare staged netmap values by walking their schemas (netmap_schema.c). */
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include <stdint.h>
#include <string.h>

/* Clone only reachable typed data. Both banks use offsets, so pointers never
 * need fixing after a bank swap. Tree depth is bounded by the fixed schemas. */
static void clone_fields(struct netmap *m, void *p, enum nm_schema schema)
{
    const struct nm_layout *l = &netmap_layouts[schema];
    for (unsigned i = 0; i < l->count && !m->error; i++) {
        const struct nm_field *f = &l->fields[i];
        uint8_t *v = (uint8_t *)p + f->offset;
        if (f->type == NETMAP_T_STRING || f->type == NETMAP_T_DECIMAL || f->type == NETMAP_T_RAW) {
            struct nm_str *s = (void *)v;
            *s = netmap_copy_string(m, (const char *)m->bank[m->published] + s->off, s->len);
        } else if (f->type == NETMAP_T_OBJECT) {
            nm_off *o = (void *)v;
            *o = netmap_schema_clone(m, *o, f->schema);
        } else if (f->type == NETMAP_T_LIST || f->type == NETMAP_T_MAP) {
            nm_off *first = (void *)v;
            netmap_schema_clone_list(m, first, f->schema);
            if (f->type == NETMAP_T_LIST && f->schema == NETMAP_S_PREFIX_ITEM)
                *first = netmap_intern_staged_prefixes(m, *first);
        } else if (f->type == NETMAP_T_FILTERIP) {
            struct nm_filter_addr *a = p;
            if (a->cap) {
                const char *cap = (const char *)m->bank[m->published] + a->cap;
                a->cap = netmap_copy_string(m, cap, strlen(cap)).off;
            }
        } else if (f->type == NETMAP_T_ENDPOINT) {
            struct nm_endpoint *ep = p;
            ep->zone = netmap_copy_string(m, (const char *)m->bank[m->published] + ep->zone.off,
                                          ep->zone.len);
        }
    }
}
/* Each copy keeps its original's next link until the following copy replaces it, and the
 * last one ends the chain. */
void netmap_schema_clone_list(struct netmap *m, nm_off *first, enum nm_schema schema)
{
    nm_off *tail = first;
    while (*tail && (*tail = netmap_schema_clone(m, *tail, schema)))
        tail = netmap_stage_link(m, *tail);
    *tail = 0;
}
nm_off netmap_schema_clone(struct netmap *m, nm_off old, enum nm_schema schema)
{
    if (!old || m->error)
        return 0;
    nm_off off = netmap_alloc(m, netmap_layouts[schema].size);
    if (!off)
        return 0;
    void *p = netmap_stage(m, off);
    memcpy(p, m->bank[m->published] + old, netmap_layouts[schema].size);
    clone_fields(m, p, schema);
    if (schema == NETMAP_S_NODE || schema == NETMAP_S_PATCH) {
        struct nm_node *node = p;
        node->metadata =
            netmap_copy_string(m, netmap_string(m, node->metadata), node->metadata.len);
        node->capmap = netmap_copy_string(m, netmap_string(m, node->capmap), node->capmap.len);
    }
    return off;
}
int netmap_schema_patchable(const struct nm_field *f)
{
    const struct nm_layout *patch = &netmap_layouts[NETMAP_S_PATCH];
    for (unsigned i = 0; i < patch->count; i++)
        if (patch->fields[i].offset == f->offset)
            return 1;
    return 0;
}
/* Compare by value. Go equates nil and empty slices, but distinguishes absent Hostinfo. */
int netmap_schema_equal(struct netmap *m, nm_off a, nm_off b, enum nm_schema schema)
{
    if (!a || !b)
        return a == b;
    const struct nm_layout *l = &netmap_layouts[schema];
    for (unsigned i = 0; i < l->count; i++) {
        const struct nm_field *f = &l->fields[i];
        if (schema == NETMAP_S_NODE && netmap_schema_patchable(f))
            continue;
        const uint8_t *x = (uint8_t *)netmap_stage(m, a) + f->offset,
                      *y = (uint8_t *)netmap_stage(m, b) + f->offset;
        switch ((enum nm_type)f->type) {
        case NETMAP_T_I64:
        case NETMAP_T_BOOL:
        case NETMAP_T_DNS_CAPS:
            if (memcmp(x, y, f->type == NETMAP_T_I64 ? sizeof(int64_t) : 1) != 0)
                return 0;
            break;
        case NETMAP_T_RAW:
        case NETMAP_T_STRING: {
            const struct nm_str *s = (const void *)x, *t = (const void *)y;
            if (s->len != t->len ||
                memcmp(netmap_stage(m, s->off), netmap_stage(m, t->off), s->len) != 0)
                return 0;
            break;
        }
        case NETMAP_T_OBJECT:
            if (!netmap_schema_equal(m, *(const nm_off *)x, *(const nm_off *)y, f->schema))
                return 0;
            break;
        case NETMAP_T_LIST: {
            nm_off u = ((const struct nm_list *)x)->off, v = ((const struct nm_list *)y)->off;
            for (; u && v; u = *netmap_stage_link(m, u), v = *netmap_stage_link(m, v))
                if (!netmap_schema_equal(m, u, v, f->schema))
                    return 0;
            if (u || v)
                return 0;
            break;
        }
        case NETMAP_T_IP:
        case NETMAP_T_PREFIX: {
            const struct netprefix *s = &((const struct nm_prefix *)x)->prefix,
                                   *t = &((const struct nm_prefix *)y)->prefix;
            if (s->family != t->family || memcmp(s->ip, t->ip, 16) != 0 ||
                (f->type == NETMAP_T_PREFIX && s->bits != t->bits))
                return 0;
            break;
        }
        case NETMAP_T_ENDPOINT: {
            const struct nm_endpoint *s = (const void *)x, *t = (const void *)y;
            if (s->family != t->family || s->port != t->port || memcmp(s->ip, t->ip, 16) != 0 ||
                s->zone.len != t->zone.len ||
                memcmp(netmap_stage(m, s->zone.off), netmap_stage(m, t->zone.off), s->zone.len) !=
                    0)
                return 0;
            break;
        }
        case NETMAP_T_OPTBOOL:
        case NETMAP_T_NODEKEY:
        case NETMAP_T_DISCOKEY:
        case NETMAP_T_TIME:
        case NETMAP_T_MAP:
        case NETMAP_T_DECIMAL:
        case NETMAP_T_FILTERIP:
        case NETMAP_T_PROTOS:
        case NETMAP_T_OLDBITS:
        case NETMAP_T_U16:
        case NETMAP_T_BADBITS:
        case NETMAP_T_EMBED:
        case NETMAP_T_SSH_POLICY:
        case NETMAP_T_BLOB:
            return 0;
        }
    }
    return 1;
}

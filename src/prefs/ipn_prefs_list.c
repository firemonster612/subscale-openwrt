/* The list prefs as typed values: reading and writing them as prefixes and strings. */
#include "base/netaddr.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static const char *list_json(const struct ipn_prefs *p, enum ipn_prefs_id id)
{
    return ipn_prefs_raw(p, &ipn_pref_fields[id]);
}

static int route_value(struct netprefix *prefix, const char *v, size_t n)
{
    char text[256];
    return json_value_string(v, n, text, sizeof text) || prefix_parse(prefix, text);
}

int ipn_prefs_next_route(const struct ipn_prefs *p, size_t *cursor, struct netprefix *prefix)
{
    const char *raw = list_json(p, IPF_ADVERTISE_ROUTES);
    size_t len = strlen(raw), n;
    const char *v;
    while ((v = json_value_item(raw, len, cursor, &n)))
        if (!route_value(prefix, v, n))
            return 1;
    return 0;
}

int ipn_prefs_next_string(const struct ipn_prefs *p, enum ipn_prefs_id id, size_t *cursor,
                          char *out, size_t cap)
{
    const char *raw = list_json(p, id);
    size_t len = strlen(raw), n, size;
    const char *v;
    while ((v = json_value_item(raw, len, cursor, &n)))
        if (!json_value_string_n(v, n, out, cap, &size))
            return (int)size;
    return -1;
}

size_t ipn_prefs_count(const struct ipn_prefs *p, enum ipn_prefs_id id)
{
    const char *raw = list_json(p, id);
    size_t len = strlen(raw), cursor = 0, n, count = 0;
    while (json_value_item(raw, len, &cursor, &n))
        count++;
    return count;
}

#ifndef UTS_OMIT_TAILNETLOCK
void ipn_prefs_read_tka_ids(const struct ipn_prefs *p, struct ipn_prefs_tka_ids *ids)
{
    memcpy(ids->json, p->persist.raw_disallowed_tka_state_ids, sizeof ids->json);
}

int ipn_prefs_restore_tka_ids(struct ipn_prefs *p, const struct ipn_prefs_tka_ids *ids)
{
    char *saved = p->persist.raw_disallowed_tka_state_ids;
    if (!strcmp(saved, ids->json))
        return 0;
    memcpy(saved, ids->json, sizeof ids->json);
    return 1;
}
#endif

int ipn_prefs_is_exit_route(const struct netprefix *prefix)
{
    static const uint8_t zero[16];
    return prefix->bits == 0 && !memcmp(prefix->ip, zero, netaddr_ip_len(prefix->family));
}

/* Which exit routes AdvertiseRoutes holds: 1 for 0.0.0.0/0, 2 for ::/0. */
static unsigned exit_routes(const struct ipn_prefs *p)
{
    size_t cursor = 0;
    struct netprefix prefix;
    unsigned found = 0;
    while (ipn_prefs_next_route(p, &cursor, &prefix))
        if (ipn_prefs_is_exit_route(&prefix))
            found |= prefix.family == AF_INET ? 1 : 2;
    return found;
}
int ipn_prefs_advertises_exit(const struct ipn_prefs *p)
{
    return exit_routes(p) == 3;
}
int ipn_prefs_advertises_default(const struct ipn_prefs *p)
{
    return exit_routes(p) != 0;
}

void ipn_prefs_list_start(struct ipn_prefs_list *l, struct ipn_prefs *p, enum ipn_prefs_id id)
{
    size_t cap;
    char *buf = ipn_prefs_raw_buf(p, &ipn_pref_fields[id], &cap);
    json_w_init(&l->w, buf, buf ? cap - 1u : 0); /* no slot: overflows, and finish fails */
    json_arr(&l->w);
}
void ipn_prefs_list_add(struct ipn_prefs_list *l, const char *s, size_t n)
{
    json_str(&l->w, s, n);
}
int ipn_prefs_list_finish(struct ipn_prefs_list *l)
{
    json_arr_end(&l->w);
    int empty = l->w.len == 2; /* "[]" */
    if (l->w.buf)
        l->w.buf[l->w.overflow || empty ? 0 : l->w.len] = 0;
    return l->w.overflow ? -1 : 0;
}

/* Drops list raw's exit routes. Returns how many routes stay, and in *size the length of "["
 * and them with their commas. With compact set it also moves them forward in place: each one
 * lands at or before where it was read. */
static size_t drop_exit_routes(char *raw, int compact, size_t *size)
{
    size_t len = strlen(raw), cursor = 0, n, kept = 0;
    const char *v;
    struct netprefix prefix;
    *size = 1;
    while ((v = json_value_item(raw, len, &cursor, &n))) {
        if (!route_value(&prefix, v, n) && ipn_prefs_is_exit_route(&prefix))
            continue;
        if (kept++ && compact)
            raw[*size] = ',';
        *size += kept > 1;
        if (compact)
            memmove(raw + *size, v, n);
        *size += n;
    }
    return kept;
}

int ipn_prefs_set_advertise_exit(struct ipn_prefs *p, int enable)
{
    static const char exits[] = ",\"0.0.0.0/0\",\"::/0\"";
    size_t cap, size;
    char *raw = ipn_prefs_raw_buf(p, &ipn_pref_fields[IPF_ADVERTISE_ROUTES], &cap);
    if (!enable && (!raw || !*raw))
        return 0; /* a null list has no exit routes to drop, and stays null */
    if (!raw)
        return -1;
    size_t kept = drop_exit_routes(raw, 0, &size);
    size_t added = enable ? sizeof exits - 1 - !kept : 0; /* no comma before the first */
    if ((enable && kept + 2 > IPN_MAX_ROUTES) || size + added + 1 >= cap)
        return -1;
    (void)drop_exit_routes(raw, 1, &size);
    raw[0] = '['; /* a null list was "" */
    memcpy(raw + size, exits + !kept, added);
    size += added;
    memcpy(raw + size, "]", 2);
    return 0;
}

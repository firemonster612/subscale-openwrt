/* Sorted, borrowed views of the reference's _profiles index. */
#include "base/gotime.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "proto/json_value.h"
#include <string.h>

static void text(struct ipn_profile p, const char *key, char out[256])
{
    size_t n;
    const char *v = json_value_member(p.json, p.len, key, &n);
    if (!v || json_value_string(v, n, out, 256))
        out[0] = 0;
}

static int compare(struct ipn_profile a, struct ipn_profile b)
{
    const char *ap = a.json, *bp = b.json;
    static const char *const keys[] = {"Created", "Name", "DomainName"};
    for (unsigned i = 0; i < 3; i++) {
        if (i == 2) {
            a.json = json_value_member(a.json, a.len, "NetworkProfile", &a.len);
            b.json = json_value_member(b.json, b.len, "NetworkProfile", &b.len);
        }
        char x[256], y[256];
        text(a, keys[i], x);
        text(b, keys[i], y);
        int c;
        if (!i) {
            struct gotime tx = {0}, ty = {0};
            (void)gotime_parse(&tx, x, strlen(x));
            (void)gotime_parse(&ty, y, strlen(y));
            c = (tx.sec > ty.sec) - (tx.sec < ty.sec);
            if (!c)
                c = (tx.nsec > ty.nsec) - (tx.nsec < ty.nsec);
        } else
            c = strcmp(x, y);
        if (c)
            return c;
    }
    /* Stable tie order within the stored JSON, without retaining a sorted array. */
    return (ap > bp) - (ap < bp);
}

int ipn_profile_id_next(size_t *cursor, char id[IPN_PROFILE_KEY_MAX])
{
    size_t len, value_len;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len);
    return raw && json_value_next(raw, len, cursor, id, IPN_PROFILE_KEY_MAX, &value_len);
}

struct ipn_profile ipn_profile_next(struct ipn_profile previous)
{
    size_t len, cursor = 0, n;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len), *p;
    struct ipn_profile next = {0};
    while (raw && (p = json_value_item(raw, len, &cursor, &n))) {
        struct ipn_profile v = {p, n};
        if ((!previous.json || compare(v, previous) > 0) && (!next.json || compare(v, next) < 0))
            next = v;
    }
    return next;
}

struct ipn_profile ipn_profile_get(const char *id)
{
    size_t len;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len);
    struct ipn_profile p = {0};
    if (raw)
        p.json = json_value_member(raw, len, id, &p.len);
    return p;
}

int ipn_profile_key(struct ipn_profile p, char key[IPN_PROFILE_KEY_MAX])
{
    size_t len;
    const char *v = p.json ? json_value_member(p.json, p.len, "Key", &len) : NULL;
    return v && !json_value_string(v, len, key, IPN_PROFILE_KEY_MAX) ? 0 : -1;
}

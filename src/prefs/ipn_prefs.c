/* ipn.Prefs: the schema's field table drives JSON writing, parsing and MaskedPrefs. */
#include "prefs/ipn_prefs.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs_internal.h"
#include "prefs/netfilter_mode.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The C type each field type is stored as, so a schema row whose type tag does not match
 * its member's own type fails to compile instead of the codec casting to the wrong type. */
enum storage {
    STORES_U8 = 1,
    STORES_I64,
    STORES_TEXT,
    STORES_NODE_KEY,
    STORES_LOCK_KEY,
    STORES_PORT,
    STORES_SLOT
};
#define STORAGE_OF_IPN_T_BOOL STORES_U8
#define STORAGE_OF_IPN_T_OPTBOOL STORES_U8
#define STORAGE_OF_IPN_T_OBJ STORES_U8 /* an IPN_NULLABLE object's presence byte */
#define STORAGE_OF_IPN_T_INT STORES_I64
#define STORAGE_OF_IPN_T_STR STORES_TEXT
#define STORAGE_OF_IPN_T_ADDR STORES_TEXT
#define STORAGE_OF_IPN_T_RAW STORES_TEXT
#define STORAGE_OF_IPN_T_STRLIST STORES_TEXT
#define STORAGE_OF_IPN_T_ENDPOINTLIST STORES_TEXT
#define STORAGE_OF_IPN_T_OBJLIST STORES_TEXT
#define STORAGE_OF_IPN_T_PREFIXLIST STORES_SLOT /* the route store slot holding the list */
#define STORAGE_OF_IPN_T_PRIVKEY STORES_NODE_KEY
#define STORAGE_OF_IPN_T_NLKEY STORES_LOCK_KEY
#define STORAGE_OF_IPN_T_PORT STORES_PORT
/* A char array member decays to char *. */
#define MEMBER_STORAGE(member) \
    _Generic(((struct ipn_prefs *)0)->member, \
        uint8_t: STORES_U8, \
        int64_t: STORES_I64, \
        char *: STORES_TEXT, \
        struct ipn_node_private: STORES_NODE_KEY, \
        struct ipn_lock_private: STORES_LOCK_KEY, \
        struct ipn_relay_port: STORES_PORT, \
        enum ipn_routes_slot: STORES_SLOT)
#define CHECK_FIELD(id, name, type, flags, member) \
    _Static_assert(STORAGE_OF_##type == MEMBER_STORAGE(member), \
                   "ipn_prefs." #member " does not store " #type);
#define CHECK_OBJECT(id, name, flags)
#define CHECK_END(id)
IPN_PREFS_SCHEMA(CHECK_FIELD, CHECK_OBJECT, CHECK_END)

/* IPN_PREFS_SCHEMA (prefs/ipn_prefs.h, which says how to add a pref) expands three times:
 * above, a compile-time check of each row's type against its member; here, the codec's
 * field table; and in the header, the IPF_<id> index of each row in this table. */
#define FIELD(id, name, type, flags, member) \
    {name, type, flags, (uint16_t)offsetof(struct ipn_prefs, member), \
     (uint32_t)sizeof(((struct ipn_prefs *)0)->member)},
#define OBJECT(id, name, flags) {name, IPN_T_OBJ, flags, 0, 0},
#define END(id) {NULL, IPN_T_END, 0, 0, 0},

/* An IPN_T_OBJ's members follow it up to its IPN_T_END. */
const struct ipn_pref_field ipn_pref_fields[] = {IPN_PREFS_SCHEMA(FIELD, OBJECT, END)};
_Static_assert(sizeof ipn_pref_fields / sizeof ipn_pref_fields[0] == IPF_COUNT, "schema ids");

/* AdvertiseRoutes as JSON text, one per slot but IPN_ROUTES_NONE. Pages are touched only as
 * a list grows. */
static char ipn_prefs_route_store[IPN_ROUTES_SLOTS - 1][IPN_ROUTES_JSON + 1];

const char *ipn_prefs_raw(const struct ipn_prefs *p, const struct ipn_pref_field *f)
{
    if (f->type != IPN_T_PREFIXLIST)
        return (const char *)p + f->off;
    return p->routes_slot ? ipn_prefs_route_store[p->routes_slot - 1] : "";
}

char *ipn_prefs_raw_buf(struct ipn_prefs *p, const struct ipn_pref_field *f, size_t *cap)
{
    if (f->type != IPN_T_PREFIXLIST) {
        *cap = f->size;
        return (char *)p + f->off;
    }
    *cap = sizeof ipn_prefs_route_store[0];
    return p->routes_slot ? ipn_prefs_route_store[p->routes_slot - 1] : NULL;
}

/* Index after entry i, skipping an IPN_T_OBJ's children. */
size_t ipn_prefs_after(size_t i)
{
    if (ipn_pref_fields[i].type != IPN_T_OBJ)
        return i + 1;
    for (int depth = 0;; i++) {
        if (ipn_pref_fields[i].type == IPN_T_OBJ)
            depth++;
        else if (ipn_pref_fields[i].type == IPN_T_END && !--depth)
            return i + 1;
    }
}

int ipn_prefs_lookup(size_t start, const char *s, size_t n)
{
    for (size_t i = start; i < IPF_COUNT && ipn_pref_fields[i].type != IPN_T_END;
         i = ipn_prefs_after(i))
        if (strlen(ipn_pref_fields[i].name) == n && !memcmp(ipn_pref_fields[i].name, s, n))
            return (int)i;
    return -1;
}

/* Each kind's id equals the row's IPF_ id, and its type guarantees the member's type. */
int ipn_prefs_get_bool(const struct ipn_prefs *p, enum ipn_prefs_bool_id id)
{
    return ((const uint8_t *)p)[ipn_pref_fields[id].off] != 0;
}
void ipn_prefs_set_bool(struct ipn_prefs *p, enum ipn_prefs_bool_id id, int value)
{
    ((uint8_t *)p)[ipn_pref_fields[id].off] = value != 0;
}
enum opt_bool ipn_prefs_get_opt(const struct ipn_prefs *p, enum ipn_prefs_opt_id id)
{
    uint8_t value = ((const uint8_t *)p)[ipn_pref_fields[id].off];
    return value == OPT_NULL ? OPT_UNSET : value;
}
void ipn_prefs_set_opt(struct ipn_prefs *p, enum ipn_prefs_opt_id id, enum opt_bool value)
{
    ((uint8_t *)p)[ipn_pref_fields[id].off] = value;
}
const char *ipn_prefs_get_str(const struct ipn_prefs *p, enum ipn_prefs_str_id id)
{
    return (const char *)p + ipn_pref_fields[id].off;
}
int ipn_prefs_set_str(struct ipn_prefs *p, enum ipn_prefs_str_id id, const char *s)
{
    char *dst = (char *)p + ipn_pref_fields[id].off;
    size_t n = strlen(s);
    if (n >= ipn_pref_fields[id].size)
        return -1;
    memcpy(dst, s, n + 1);
    return 0;
}

void ipn_prefs_mark(uint8_t *mask, enum ipn_prefs_id id)
{
    size_t i = 0, end = ipn_prefs_after(0);
    while (end <= (size_t)id) {
        i = end;
        end = ipn_prefs_after(i);
    }
    if (ipn_pref_fields[i].flags & IPN_MASKOBJ && (size_t)id != i)
        mask[id] = 1;
    else
        memset(mask + i, 1, end - i);
}

void ipn_prefs_clear(struct ipn_prefs *p, enum ipn_routes_slot slot)
{
    memset(p, 0, sizeof *p);
    p->routes_slot = slot;
    if (slot)
        ipn_prefs_route_store[slot - 1][0] = 0;
}

/* Copies src's routes into dst's slot, if it has one. */
static void copy_routes(struct ipn_prefs *dst, const struct ipn_prefs *src)
{
    const struct ipn_pref_field *f = &ipn_pref_fields[IPF_ADVERTISE_ROUTES];
    size_t cap;
    char *to = ipn_prefs_raw_buf(dst, f, &cap);
    const char *from = ipn_prefs_raw(src, f);
    if (to && to != from)
        memcpy(to, from, strlen(from) + 1);
}

void ipn_prefs_clone(struct ipn_prefs *dst, const struct ipn_prefs *src, enum ipn_routes_slot slot)
{
    *dst = *src;
    dst->routes_slot = slot;
    copy_routes(dst, src);
}

void ipn_prefs_default(struct ipn_prefs *p, enum ipn_routes_slot slot)
{
    ipn_prefs_clear(p, slot);
    p->corp_dns = 1;
    p->netfilter_mode = NETFILTER_ON;
    p->no_stateful_filtering = OPT_TRUE;
    p->auto_update.check = 1;
}

static int is_empty(const struct ipn_pref_field *f, const char *v)
{
    if (f->type == IPN_T_PORT)
        return !((const struct ipn_relay_port *)v)->set;
    if (ipn_prefs_is_raw(f->type) && v[0] == '[' && v[1] == ']')
        return 1;
    return f->type == IPN_T_INT ? !*(const int64_t *)v : !*v;
}

int ipn_prefs_node_key_present(const struct ipn_node_private *key)
{
    static const uint8_t zero[32];
    return !crypto_equal(key->key.b, zero, sizeof zero);
}

static void write_key(struct json_w *w, int type, const char *v, int sanitize)
{
    const uint8_t *bytes;
    if (type == IPN_T_PRIVKEY) {
        const struct ipn_node_private *key = (const struct ipn_node_private *)v;
        bytes = key->key.b;
    } else {
        const struct ipn_lock_private *key = (const struct ipn_lock_private *)v;
        bytes = key->bytes;
    }
    char text[160];
    size_t prefix = fmt_copy(text, sizeof text, ipn_prefs_key_prefix(type));
    size_t digits = ipn_prefs_key_hex(type);
    if (sanitize)
        memset(text + prefix, '0', digits);
    else
        hex_encode(text + prefix, bytes, digits / 2);
    json_str(w, text, prefix + digits);
    crypto_wipe(text, sizeof text);
}

static void write_value(struct json_w *w, const struct ipn_pref_field *f, const char *v,
                        int sanitize)
{
    switch (f->type) {
    case IPN_T_BOOL:
        json_bool(w, *v);
        break;
    case IPN_T_OPTBOOL:
        if (*v == OPT_UNSET || *v == OPT_NULL)
            json_null(w);
        else
            json_bool(w, *v == OPT_TRUE);
        break;
    case IPN_T_PORT:
        json_i64(w, ((const struct ipn_relay_port *)v)->value);
        break;
    case IPN_T_INT:
        json_i64(w, *(const int64_t *)v);
        break;
    case IPN_T_STR:
    case IPN_T_ADDR:
        json_str(w, v, strlen(v));
        break;
    case IPN_T_PRIVKEY:
    case IPN_T_NLKEY:
        write_key(w, f->type, v, sanitize);
        break;
    default:
        if (*v)
            json_raw(w, v, strlen(v));
        else
            json_null(w);
    }
}

/* Writes the members from entry i up to its END; returns the index after it. */
static size_t write_members(struct json_w *w, const struct ipn_prefs *p, size_t i, int sanitize)
{
    while (i < IPF_COUNT && ipn_pref_fields[i].type != IPN_T_END) {
        const struct ipn_pref_field *f = &ipn_pref_fields[i];
        const char *v = ipn_prefs_raw(p, f);
        /* stripKeysFromPrefs sets the attestation key to nil, which omitzero omits. */
        int stripped = sanitize && i == IPF_ATTESTATION_KEY;
        if (f->type != IPN_T_OBJ && (f->flags & IPN_OMITEMPTY) && (is_empty(f, v) || stripped)) {
            i++;
            continue;
        }
        json_key(w, f->name);
        if (f->type != IPN_T_OBJ) {
            write_value(w, f, v, sanitize);
            i++;
            continue;
        }
        if ((f->flags & IPN_NULLABLE) && !*v) {
            json_null(w);
            i = ipn_prefs_after(i);
            continue;
        }
        json_obj(w);
        i = write_members(w, p, i + 1, sanitize);
        json_obj_end(w);
    }
    return i + 1;
}

static void write_set_key(struct json_w *w, const char *name)
{
    char key[64];
    fmt(key, sizeof key, "%sSet", name);
    json_key(w, key);
}

/* MaskedPrefs' "<Name>Set" members for the entries mask selects. An IPN_MASKOBJ object such as
 * AutoUpdate gets an object of its members' "<Name>Set" instead. */
static void write_mask(struct json_w *w, const uint8_t *mask)
{
    for (size_t i = 0, end; i < IPF_COUNT; i = end) {
        end = ipn_prefs_after(i);
        const char *name = ipn_pref_fields[i].name;
        if (!(ipn_pref_fields[i].flags & IPN_MASKOBJ)) {
            if (mask[i]) {
                write_set_key(w, name);
                json_bool(w, 1);
            }
            continue;
        }
        size_t first = i + 1, k = first, last = end - 1; /* members, up to its IPN_T_END */
        while (k < last && !mask[k])
            k++;
        if (k == last)
            continue;
        write_set_key(w, name);
        json_obj(w);
        for (k = first; k < last; k++)
            if (mask[k]) {
                write_set_key(w, ipn_pref_fields[k].name);
                json_bool(w, 1);
            }
        json_obj_end(w);
    }
}

void ipn_prefs_write(struct json_w *w, const struct ipn_prefs *p, enum ipn_prefs_keys keys,
                     const uint8_t *mask)
{
    json_obj(w);
    write_members(w, p, 0, keys == IPN_PREFS_SANITIZED);
    if (mask)
        write_mask(w, mask);
    json_obj_end(w);
}

void ipn_prefs_copy(struct ipn_prefs *dst, const struct ipn_prefs *src, enum ipn_prefs_id id)
{
    const struct ipn_pref_field *f = &ipn_pref_fields[id];
    if (f->type == IPN_T_PREFIXLIST)
        copy_routes(dst, src);
    else
        memcpy((char *)dst + f->off, (const char *)src + f->off, f->size);
}

int ipn_prefs_same_text(const struct ipn_prefs *a, const struct ipn_prefs *b, enum ipn_prefs_id id)
{
    const struct ipn_pref_field *f = &ipn_pref_fields[id];
    return !strcmp(ipn_prefs_raw(a, f), ipn_prefs_raw(b, f));
}

void ipn_prefs_apply(struct ipn_prefs *dst, const struct ipn_prefs *src, const uint8_t *mask)
{
    for (size_t i = 0; i < IPF_COUNT; i++)
        if (mask[i] && ipn_pref_fields[i].type != IPN_T_END &&
            (ipn_pref_fields[i].type != IPN_T_OBJ || ipn_pref_fields[i].flags & IPN_NULLABLE))
            ipn_prefs_copy(dst, src, (enum ipn_prefs_id)i);
}

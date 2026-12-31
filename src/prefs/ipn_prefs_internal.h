/* Private to the Prefs codec: ipn_prefs.c (the field table), parse, validate and merge. */
#ifndef SUBSCALE_IPN_PREFS_INTERNAL_H
#define SUBSCALE_IPN_PREFS_INTERNAL_H
#include <stddef.h>
#include <stdint.h>

/* Field types. Strings are NUL-terminated text; IPN_T_RAW up to IPN_T_OBJ hold
 * one compact JSON value. */
enum {
    IPN_T_BOOL,
    IPN_T_OPTBOOL,
    IPN_T_INT,
    IPN_T_STR,
    IPN_T_ADDR,
    IPN_T_PRIVKEY,
    IPN_T_NLKEY,
    IPN_T_PORT,
    IPN_T_RAW,
    IPN_T_STRLIST,
    IPN_T_OBJLIST,
    IPN_T_PREFIXLIST,
    IPN_T_ENDPOINTLIST,
    IPN_T_OBJ,
    IPN_T_END
};
enum {
    IPN_OMITEMPTY = 1,
    IPN_NULLABLE = 2,
    IPN_MASKOBJ = 4,
    IPN_NOMASK = 8,
    IPN_DROP_OVERSIZED_SAVED = 16
};
/* off and size locate a member of struct ipn_prefs. ipn_prefs.c checks at compile time that
 * the member's C type is the one type stores, so the codec casts the member to that type. */
struct ipn_pref_field {
    const char *name;
    uint8_t type, flags;
    uint16_t off;
    uint32_t size;
};

extern const struct ipn_pref_field ipn_pref_fields[];
/* The field index of the member named s[0..n) at the object level starting at
 * index start (0 for top-level Prefs), or -1. */
int ipn_prefs_lookup(size_t start, const char *s, size_t n);
size_t ipn_prefs_after(size_t i);

static inline int ipn_prefs_is_raw(int type)
{
    return type >= IPN_T_RAW && type < IPN_T_OBJ;
}
/* Key text: a prefix and a fixed number of hex digits; "" means the zero key. */
static inline const char *ipn_prefs_key_prefix(int type)
{
    return type == IPN_T_PRIVKEY ? "privkey:" : "nlpriv:";
}
static inline size_t ipn_prefs_key_hex(int type)
{
    return type == IPN_T_PRIVKEY ? 64 : 128;
}

struct ipn_prefs;
/* The text of raw field f in p: in p itself, or for an IPN_T_PREFIXLIST in its route store slot,
 * "" (null) when it has none. */
const char *ipn_prefs_raw(const struct ipn_prefs *p, const struct ipn_pref_field *f);
/* The same text to write, and its size with the NUL in *cap; NULL when p has no slot. */
char *ipn_prefs_raw_buf(struct ipn_prefs *p, const struct ipn_pref_field *f, size_t *cap);

#endif

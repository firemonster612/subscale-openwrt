/* Streaming Prefs and MaskedPrefs JSON decoding. */
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "crypto/crypto.h"
#include "prefs/ipn_prefs.h"
#include "prefs/ipn_prefs_internal.h"
#include "proto/json.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

/* A ctx byte describes one open object: the schema row where its members start, and
 * whether it is a MaskedPrefs mask object ("AutoUpdateSet": {...}) of "<Name>Set" marks. */
enum {
    CTX_MEMBERS = 127u,
    CTX_MASK_OBJECT = 128u
};
_Static_assert((unsigned)IPF_COUNT <= CTX_MEMBERS, "every schema row must fit below the mask flag");
/* The ctx byte of the object the IPN_T_OBJ row i opens. */
static inline uint8_t ctx_object(int i)
{
    return (uint8_t)(i + 1);
}
static inline size_t ctx_members(uint8_t ctx)
{
    return ctx & CTX_MEMBERS;
}

static enum ipn_prefs_step set_key(int type, char *v, const char *s, size_t n)
{
    const char *prefix = ipn_prefs_key_prefix(type);
    size_t p = strlen(prefix), digits = ipn_prefs_key_hex(type);
    if (n != p + digits || memcmp(s, prefix, p) != 0)
        return IPN_PREFS_FAILED;
    const char *hex = s + p;
    uint8_t bytes[64];
    int invalid = hex_decode(bytes, hex, digits);
    if (!invalid) {
        uint8_t *dst;
        if (type == IPN_T_PRIVKEY) {
            struct ipn_node_private *key = (struct ipn_node_private *)v;
            dst = key->key.b;
        } else {
            struct ipn_lock_private *key = (struct ipn_lock_private *)v;
            dst = key->bytes;
            key->present = 1;
        }
        memcpy(dst, bytes, digits / 2);
    }
    crypto_wipe(bytes, sizeof bytes);
    return invalid ? IPN_PREFS_FAILED : IPN_PREFS_MORE;
}

void ipn_prefs_parser_init(struct ipn_prefs_parser *pp, struct ipn_prefs *p, uint8_t *mask)
{
    memset(pp, 0, sizeof *pp);
    pp->p = p;
    pp->mask = mask;
    pp->field = -1;
}

static enum ipn_prefs_step enter(struct ipn_prefs_parser *pp, uint8_t ctx)
{
    if (pp->depth + 1u >= sizeof pp->ctx)
        return IPN_PREFS_FAILED;
    pp->ctx[++pp->depth] = ctx;
    return IPN_PREFS_MORE;
}

/* Whether the current field, too big for its member, is dropped rather than failing. */
static int drops_oversized(const struct ipn_prefs_parser *pp)
{
    return pp->saved && (ipn_pref_fields[pp->field].flags & IPN_DROP_OVERSIZED_SAVED);
}

static enum ipn_prefs_step finish_raw(struct ipn_prefs_parser *pp)
{
    if (pp->raw.overflow) {
        if (!drops_oversized(pp))
            return IPN_PREFS_FAILED;
        pp->raw.buf[0] = 0;
        pp->dropped_oversized = 1;
        return IPN_PREFS_MORE;
    }
    pp->raw.buf[pp->raw.len] = 0;
    return IPN_PREFS_MORE;
}

/* Return the canonical spelling of a typed list element. */
static int canonical_ip(int type, const char *s, char *out, size_t cap)
{
    if (type == IPN_T_PREFIXLIST) {
        struct netprefix prefix;
        return prefix_parse(&prefix, s) || prefix_format(&prefix, out, cap);
    }
    struct netaddr addr;
    const char *zone;
    size_t len;
    return netaddr_parse_port_zone(&addr, s, &zone, &len) ||
        netaddr_format_port_zone(&addr, out, cap, zone, len) >= cap;
}

/* Validate typed lists as the JSON lexer gives us each decoded item. */
static int list_token(struct ipn_prefs_parser *pp, enum json_tok t, const char *s, size_t n,
                      char canonical[256])
{
    int type = ipn_pref_fields[pp->field].type;
    if (type == IPN_T_RAW || pp->raw_depth > 1)
        return 0;
    if (!pp->raw_depth)
        return t == JSON_ARR ? 0 : -1;
    if (t == JSON_ARR_END)
        return 0;
    if (type == IPN_T_OBJLIST)
        return t == JSON_OBJ ? 0 : -1;
    if (t != JSON_STR || n >= 256 || memchr(s, 0, n))
        return -1;
    if (type == IPN_T_STRLIST)
        return 0;
    if (++pp->raw_items > (type == IPN_T_PREFIXLIST ? IPN_MAX_ROUTES : IPN_MAX_RELAY_ENDPOINTS)) {
        if (!drops_oversized(pp))
            return -1;
        pp->raw.overflow = 1;
    }
    char text[256];
    memcpy(text, s, n);
    text[n] = 0;
    return canonical_ip(type, text, canonical, 256) ? -1 : 1;
}

static enum ipn_prefs_step capture(struct ipn_prefs_parser *pp, enum json_tok t, const char *s,
                                   size_t n)
{
    char canonical[256];
    int normalized = list_token(pp, t, s, n, canonical);
    if (normalized < 0)
        return IPN_PREFS_FAILED;
    if (normalized)
        json_str(&pp->raw, canonical, strlen(canonical));
    else
        json_w_token(&pp->raw, t, s, n);
    if (t == JSON_OBJ || t == JSON_ARR)
        pp->raw_depth++;
    else if (t == JSON_OBJ_END || t == JSON_ARR_END)
        pp->raw_depth--;
    return pp->raw_depth ? IPN_PREFS_MORE : finish_raw(pp);
}

/* Stores a scalar into field f; fails on a type mismatch. */
static enum ipn_prefs_step set_scalar(const struct ipn_pref_field *f, char *v, enum json_tok t,
                                      const char *s, size_t n)
{
    if (f->type == IPN_T_PORT) {
        struct ipn_relay_port *port = (struct ipn_relay_port *)v;
        if (t == JSON_NULL) {
            *port = (struct ipn_relay_port){0};
            return IPN_PREFS_MORE;
        }
        uint64_t nport;
        if (t != JSON_NUM || parse_u64(s, n, 10, &nport) || nport > UINT16_MAX)
            return IPN_PREFS_FAILED;
        *port = (struct ipn_relay_port){.value = (uint16_t)nport, .set = 1};
        return IPN_PREFS_MORE;
    }
    if (t == JSON_NULL) { /* Go leaves non-pointer fields unchanged on null. */
        if (f->type == IPN_T_OPTBOOL)
            *v = OPT_NULL;
        return IPN_PREFS_MORE;
    }
    switch (f->type) {
    case IPN_T_BOOL:
    case IPN_T_OPTBOOL:
        if (t != JSON_TRUE && t != JSON_FALSE)
            return IPN_PREFS_FAILED;
        if (f->type == IPN_T_BOOL)
            *v = (char)(t == JSON_TRUE);
        else
            *v = (char)(t == JSON_TRUE ? OPT_TRUE : OPT_FALSE);
        return IPN_PREFS_MORE;
    case IPN_T_INT:
        return t == JSON_NUM && !json_parse_i64(s, n, (int64_t *)v) ? IPN_PREFS_MORE
                                                                    : IPN_PREFS_FAILED;
    default:
        break;
    }
    if (f->type == IPN_T_PRIVKEY || f->type == IPN_T_NLKEY)
        return t == JSON_STR ? set_key(f->type, v, s, n) : IPN_PREFS_FAILED;
    if (t != JSON_STR || n >= f->size || memchr(s, 0, n))
        return IPN_PREFS_FAILED;
    memcpy(v, s, n);
    v[n] = 0;
    if (f->type == IPN_T_ADDR && n) {
        struct netaddr address;
        if (netaddr_parse(&address, v) || netaddr_format(&address, v, f->size) < 0)
            return IPN_PREFS_FAILED;
    }
    return IPN_PREFS_MORE;
}

enum ipn_prefs_step ipn_prefs_token(struct ipn_prefs_parser *pp, enum json_tok t, const char *s,
                                    size_t n, int truncated)
{
    if (truncated && (pp->raw_depth || (pp->field >= 0 && t != JSON_KEY))) {
        if (!pp->raw_depth || !drops_oversized(pp))
            return IPN_PREFS_FAILED;
        pp->raw.overflow = 1;
        return IPN_PREFS_MORE;
    }
    if (pp->raw_depth)
        return capture(pp, t, s, n);
    if (pp->skip) {
        if (t == JSON_OBJ || t == JSON_ARR)
            pp->skip++;
        else if (t == JSON_OBJ_END || t == JSON_ARR_END)
            pp->skip--;
        return IPN_PREFS_MORE;
    }
    if (!pp->depth) {
        if (t == JSON_NULL)
            return IPN_PREFS_DONE;
        if (t != JSON_OBJ)
            return IPN_PREFS_FAILED;
        pp->depth = 1;
        pp->ctx[1] = 0; /* Prefs itself: its members start at row 0 */
        return IPN_PREFS_MORE;
    }
    if (t == JSON_OBJ_END)
        return --pp->depth ? IPN_PREFS_MORE : IPN_PREFS_DONE;
    if (t == JSON_KEY) {
        uint8_t ctx = pp->ctx[pp->depth];
        pp->field = (int16_t)ipn_prefs_lookup(ctx_members(ctx), s, n);
        pp->mark = (ctx & CTX_MASK_OBJECT) != 0;
        if (pp->mark)
            pp->field = -1;
        if (pp->field < 0 && pp->mask && (pp->depth == 1 || pp->mark) && n > 3 &&
            !memcmp(s + n - 3, LIT("Set"))) {
            pp->field = (int16_t)ipn_prefs_lookup(ctx_members(ctx), s, n - 3);
            pp->mark = pp->field >= 0;
            if (pp->field >= 0 && ipn_pref_fields[pp->field].flags & IPN_NOMASK)
                pp->field = -1;
        }
        return IPN_PREFS_MORE;
    }
    int i = pp->field;
    pp->field = -1;
    if (i < 0) {
        if (t == JSON_OBJ || t == JSON_ARR)
            pp->skip = 1;
        return IPN_PREFS_MORE;
    }
    const struct ipn_pref_field *f = &ipn_pref_fields[i];
    char *v = (char *)pp->p + f->off;
    if (pp->mark) { /* "<Name>Set": true, or a nested mask object like AutoUpdateSet */
        int maskobj = (f->flags & IPN_MASKOBJ) != 0;
        if (!maskobj && (t == JSON_TRUE || t == JSON_FALSE)) {
            if (t == JSON_TRUE)
                ipn_prefs_mark(pp->mask, (enum ipn_prefs_id)i);
            else
                memset(pp->mask + i, 0, ipn_prefs_after((size_t)i) - (size_t)i);
        } else if (t == JSON_OBJ && maskobj)
            return enter(pp, ctx_object(i) | CTX_MASK_OBJECT);
        else if (t != JSON_NULL)
            return IPN_PREFS_FAILED;
        return IPN_PREFS_MORE;
    }
    if (f->type == IPN_T_OBJ) {
        if (t == JSON_NULL) {
            if (f->flags & IPN_NULLABLE)
                *v = 0;
            return IPN_PREFS_MORE;
        }
        if (t != JSON_OBJ)
            return IPN_PREFS_FAILED;
        if (f->flags & IPN_NULLABLE)
            *v = 1;
        return enter(pp, ctx_object(i));
    }
    if (ipn_prefs_is_raw(f->type)) {
        size_t cap;
        char *raw = ipn_prefs_raw_buf(pp->p, f, &cap);
        if (t == JSON_NULL) {
            if (raw)
                *raw = 0;
            return IPN_PREFS_MORE;
        }
        if (!raw)
            return IPN_PREFS_FAILED; /* routes for a prefs with no slot to hold them */
        pp->field = (int16_t)i;
        pp->raw_items = 0;
        json_w_init(&pp->raw, raw, cap - 1u);
        return capture(pp, t, s, n);
    }
    return set_scalar(f, v, t, s, n);
}

struct parse_ctx {
    struct ipn_prefs_parser pp;
    enum ipn_prefs_step result;
};
static int parse_cb(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct parse_ctx *c = ctx;
    c->result = ipn_prefs_token(&c->pp, t, s, n, truncated);
    return c->result == IPN_PREFS_FAILED;
}

static int parse(struct ipn_prefs *p, uint8_t *mask, const char *json, size_t n, int saved)
{
    char scratch[IPN_PREFS_TOKEN_CAP];
    struct json_parser jp;
    struct parse_ctx c;
    ipn_prefs_parser_init(&c.pp, p, mask);
    c.pp.saved = (uint8_t)saved;
    c.result = IPN_PREFS_MORE;
    json_init(&jp, scratch, sizeof scratch, parse_cb, &c);
    if (json_feed(&jp, (const uint8_t *)json, n) < 0 || json_feed(&jp, NULL, 0) != JSON_DONE)
        return -1;
    return c.result == IPN_PREFS_DONE ? c.pp.dropped_oversized : -1;
}

int ipn_prefs_parse(struct ipn_prefs *p, uint8_t *mask, const char *json, size_t n)
{
    return parse(p, mask, json, n, 0);
}

int ipn_prefs_parse_saved(struct ipn_prefs *p, const char *json, size_t n)
{
    return parse(p, NULL, json, n, 1);
}

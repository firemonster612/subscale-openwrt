/* The CBOR subset of tka: strict decoding and CTAP2 canonical encoding. */
#include "tka/tka_cbor_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MAX_ARRAY = 4096,
    MAX_PAIRS = 1024,
    MAX_STRMAP = 64,
    MAX_FIELDS = 8
};

int tka_cbor_head(struct cbor_r *r, uint8_t *major, uint64_t *arg)
{
    if (r->pos >= r->n)
        return -1;
    uint8_t b = r->p[r->pos++], ai = b & 31;
    *major = b >> 5;
    if (*major == CBOR_TAG)
        return -1;
    if (ai < 24) {
        *arg = ai;
        return 0;
    }
    if (ai > 27)
        return -1;
    size_t len = (size_t)1 << (ai - 24);
    if (len > r->n - r->pos)
        return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++)
        v = v << 8 | r->p[r->pos++];
    /* Simple values 24..31 in the one-byte form are not well-formed. */
    if (*major == CBOR_SIMPLE && ai == 24 && v < 32)
        return -1;
    *arg = v;
    return 0;
}

static int valid_utf8(const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint8_t c = s[i];
        size_t len = 4;
        if (c < 0x80)
            len = 1;
        else if ((c & 0xe0) == 0xc0)
            len = 2;
        else if ((c & 0xf0) == 0xe0)
            len = 3;
        if (c >= 0xf8 || (c & 0xc0) == 0x80 || len > n - i)
            return 0;
        uint32_t cp = len == 1 ? c : c & (0x7f >> len);
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xc0) != 0x80)
                return 0;
            cp = cp << 6 | (s[i + k] & 0x3f);
        }
        static const uint32_t min[] = {0, 0, 0x80, 0x800, 0x10000};
        if (cp < min[len] || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return 0;
        i += len;
    }
    return 1;
}

/* A string item's bytes after its head; -1 when truncated or invalid UTF-8 text. */
static int string_body(struct cbor_r *r, uint8_t major, uint64_t len, const uint8_t **s)
{
    if (len > r->n - r->pos)
        return -1;
    *s = r->p + r->pos;
    r->pos += (size_t)len;
    return major == CBOR_TEXT && !valid_utf8(*s, (size_t)len) ? -1 : 0;
}

int tka_cbor_skip(struct cbor_r *r, unsigned depth)
{
    uint8_t major;
    uint64_t arg;
    const uint8_t *s;
    if (tka_cbor_head(r, &major, &arg))
        return -1;
    switch (major) {
    case CBOR_BYTES:
    case CBOR_TEXT:
        return string_body(r, major, arg, &s);
    case CBOR_ARRAY:
    case CBOR_MAP:
        if (depth > CBOR_MAX_DEPTH || arg > (major == CBOR_ARRAY ? MAX_ARRAY : MAX_PAIRS))
            return -1;
        for (uint64_t i = 0; i < arg * (major == CBOR_MAP ? 2 : 1); i++)
            if (tka_cbor_skip(r, depth + 1))
                return -1;
        return 0;
    default:
        return 0;
    }
}

int tka_cbor_null(struct cbor_r *r)
{
    if (r->pos < r->n && (r->p[r->pos] == CBOR_NULL || r->p[r->pos] == CBOR_NULL + 1)) {
        r->pos++;
        return 1;
    }
    return 0;
}

void tka_cbor_put_raw(struct cbor_w *w, const void *p, size_t n)
{
    if (w->overflow || n > w->cap - w->len) {
        w->overflow = 1;
        return;
    }
    if (n)
        memcpy(w->p + w->len, p, n);
    w->len += n;
}
void tka_cbor_put_head(struct cbor_w *w, uint8_t major, uint64_t arg)
{
    uint8_t b[9];
    /* The argument's bytes after the head byte, and the head's additional information. */
    static const uint8_t info[9] = {0, 24, 25, 0, 26, 0, 0, 0, 27};
    size_t n = 8;
    if (arg < 24)
        n = 0;
    else if (arg <= 0xff)
        n = 1;
    else if (arg <= 0xffff)
        n = 2;
    else if (arg <= 0xffffffff)
        n = 4;
    b[0] = (uint8_t)(major << 5 | (n ? info[n] : arg));
    for (size_t i = 0; i < n; i++)
        b[1 + i] = (uint8_t)(arg >> (8 * (n - 1 - i)));
    tka_cbor_put_raw(w, b, n + 1);
}
void tka_cbor_put_bytes(struct cbor_w *w, const void *p, size_t n)
{
    tka_cbor_put_head(w, CBOR_BYTES, n);
    tka_cbor_put_raw(w, p, n);
}

static int value(struct cbor_r *r, const struct cbor_field *f, unsigned depth, struct cbor_w *w);
static int canonical_struct(struct cbor_r *r, const struct cbor_schema *s, unsigned depth,
                            struct cbor_w *w, uint32_t *present);

static int integer(struct cbor_r *r, uint8_t kind, struct cbor_w *w)
{
    uint8_t major;
    uint64_t arg;
    if (tka_cbor_null(r)) {
        tka_cbor_put_head(w, CBOR_UINT, 0); /* null leaves a Go integer at zero */
        return 0;
    }
    if (tka_cbor_head(r, &major, &arg))
        return -1;
    if (major == CBOR_NEGINT && kind == CBOR_KIND_I64 && arg <= INT64_MAX) {
        tka_cbor_put_head(w, CBOR_NEGINT, arg);
        return 0;
    }
    if (major != CBOR_UINT || (kind == CBOR_KIND_U8 && arg > 0xff) ||
        (kind == CBOR_KIND_I64 && arg > INT64_MAX))
        return -1;
    tka_cbor_put_head(w, CBOR_UINT, arg);
    return 0;
}

static int bytes(struct cbor_r *r, uint8_t kind, struct cbor_w *w)
{
    uint8_t major;
    uint64_t len;
    const uint8_t *s;
    if (tka_cbor_null(r)) {
        tka_cbor_put_raw(w, (const uint8_t[]){CBOR_NULL}, 1);
        return 0;
    }
    if (tka_cbor_head(r, &major, &len) || major != CBOR_BYTES || string_body(r, major, len, &s) ||
        (kind == CBOR_KIND_HASH && len != 32))
        return -1;
    tka_cbor_put_bytes(w, s, (size_t)len);
    return 0;
}

static int array(struct cbor_r *r, const struct cbor_field *f, unsigned depth, struct cbor_w *w)
{
    uint8_t major;
    uint64_t count;
    if (tka_cbor_null(r)) {
        tka_cbor_put_raw(w, (const uint8_t[]){CBOR_NULL}, 1);
        return 0;
    }
    if (tka_cbor_head(r, &major, &count) || major != CBOR_ARRAY || count > MAX_ARRAY ||
        depth > CBOR_MAX_DEPTH)
        return -1;
    tka_cbor_put_head(w, CBOR_ARRAY, count);
    struct cbor_field elem = {
        0, f->kind == CBOR_KIND_BYTES_ARRAY ? CBOR_KIND_BYTES : CBOR_KIND_STRUCT, 0, f->sub};
    for (uint64_t i = 0; i < count; i++)
        if (value(r, &elem, depth + 1, w))
            return -1;
    return 0;
}

struct str {
    const uint8_t *s;
    size_t n;
};
static int text(struct cbor_r *r, struct str *out)
{
    uint8_t major;
    uint64_t len;
    if (tka_cbor_null(r)) {
        *out = (struct str){0};
        return 0;
    }
    if (tka_cbor_head(r, &major, &len) || major != CBOR_TEXT)
        return -1;
    out->n = (size_t)len;
    return string_body(r, major, len, &out->s);
}
/* CTAP2 order: shorter encodings first, then bytewise. */
static int str_less(struct str a, struct str b)
{
    if (a.n != b.n)
        return a.n < b.n;
    return a.n && memcmp(a.s, b.s, a.n) < 0;
}
static int strmap(struct cbor_r *r, unsigned depth, struct cbor_w *w)
{
    uint8_t major;
    uint64_t count;
    struct str k[MAX_STRMAP] = {{0}}, v[MAX_STRMAP] = {{0}};
    uint8_t emitted[MAX_STRMAP] = {0};
    if (tka_cbor_null(r)) {
        tka_cbor_put_raw(w, (const uint8_t[]){CBOR_NULL}, 1);
        return 0;
    }
    if (tka_cbor_head(r, &major, &count) || major != CBOR_MAP || count > MAX_STRMAP ||
        depth > CBOR_MAX_DEPTH)
        return -1;
    for (size_t i = 0; i < count; i++) {
        if (text(r, &k[i]) || text(r, &v[i]))
            return -1;
        for (size_t j = 0; j < i; j++)
            if (k[j].n == k[i].n && (!k[i].n || !memcmp(k[j].s, k[i].s, k[i].n)))
                return -1;
    }
    tka_cbor_put_head(w, CBOR_MAP, count);
    for (size_t done = 0; done < count; done++) {
        size_t best = count;
        for (size_t i = 0; i < count; i++)
            if (!emitted[i] && (best == count || str_less(k[i], k[best])))
                best = i;
        tka_cbor_put_head(w, CBOR_TEXT, k[best].n);
        tka_cbor_put_raw(w, k[best].s, k[best].n);
        tka_cbor_put_head(w, CBOR_TEXT, v[best].n);
        tka_cbor_put_raw(w, v[best].s, v[best].n);
        emitted[best] = 1;
    }
    return 0;
}

static int value(struct cbor_r *r, const struct cbor_field *f, unsigned depth, struct cbor_w *w)
{
    if ((f->flags & CBOR_POINTER) && tka_cbor_null(r)) {
        tka_cbor_put_raw(w, (const uint8_t[]){CBOR_NULL}, 1);
        return 0;
    }
    switch (f->kind) {
    case CBOR_KIND_U8:
    case CBOR_KIND_U64:
    case CBOR_KIND_I64:
        return integer(r, f->kind, w);
    case CBOR_KIND_BYTES:
    case CBOR_KIND_HASH:
        return bytes(r, f->kind, w);
    case CBOR_KIND_BYTES_ARRAY:
    case CBOR_KIND_STRUCT_ARRAY:
        return array(r, f, depth, w);
    case CBOR_KIND_STRMAP:
        return strmap(r, depth, w);
    default:
        return canonical_struct(r, f->sub, depth, w, NULL);
    }
}

/* Whether a present omitempty value is empty in Go: zero, nil, or no elements. */
static int empty(const uint8_t *p, size_t n, const struct cbor_field *f)
{
    if (p[0] == CBOR_NULL || p[0] == CBOR_NULL + 1)
        return 1;
    if (f->kind == CBOR_KIND_STRUCT || (f->flags & CBOR_POINTER))
        return 0;
    struct cbor_r r = {p, n, 0};
    uint8_t major;
    uint64_t arg;
    if (tka_cbor_head(&r, &major, &arg))
        return 0;
    return arg == 0 && major != CBOR_NEGINT;
}

/* Emits field f's default when it is absent: zero, or null for nil slices and pointers. */
static void absent(const struct cbor_field *f, struct cbor_w *w, unsigned *pairs)
{
    if (f->flags & CBOR_OMITEMPTY)
        return;
    tka_cbor_put_head(w, CBOR_UINT, f->key);
    if (f->kind <= CBOR_KIND_I64 && !(f->flags & CBOR_POINTER))
        tka_cbor_put_head(w, CBOR_UINT, 0);
    else
        tka_cbor_put_raw(w, (const uint8_t[]){CBOR_NULL}, 1);
    ++*pairs;
}

static int canonical_struct(struct cbor_r *r, const struct cbor_schema *s, unsigned depth,
                            struct cbor_w *w, uint32_t *present)
{
    uint8_t major;
    uint64_t count, key;
    size_t at[MAX_FIELDS] = {0};
    uint64_t seen = 0;
    if (tka_cbor_null(r))
        count = 0; /* a nil element of []T is T's zero value */
    else if (tka_cbor_head(r, &major, &count) || major != CBOR_MAP || count > MAX_PAIRS ||
             depth > CBOR_MAX_DEPTH)
        return -1;
    for (uint64_t i = 0; i < count; i++) {
        size_t key_at = r->pos;
        if (tka_cbor_head(r, &major, &key))
            return -1;
        if (major != CBOR_UINT) {
            r->pos = key_at;
            if (tka_cbor_skip(r, depth + 1) || tka_cbor_skip(r, depth + 1))
                return -1;
            continue;
        }
        if (key < 64 && (seen >> key & 1))
            return -1;
        if (key < 64)
            seen |= (uint64_t)1 << key;
        for (unsigned j = 0; j < s->count; j++)
            if (s->fields[j].key == key)
                at[j] = r->pos;
        if (tka_cbor_skip(r, depth + 1))
            return -1;
    }
    /* Encode each field to learn emptiness, then patch the map head's pair count, which
     * stays below 24 and so in the head byte. */
    size_t start = w->len;
    unsigned pairs = 0;
    tka_cbor_put_head(w, CBOR_MAP, s->count);
    for (unsigned j = 0; j < s->count; j++) {
        const struct cbor_field *f = &s->fields[j];
        if (!(seen >> f->key & 1)) {
            absent(f, w, &pairs);
            continue;
        }
        struct cbor_r v = {r->p, r->n, at[j]};
        size_t key_len = w->len;
        tka_cbor_put_head(w, CBOR_UINT, f->key);
        size_t val = w->len;
        if (value(&v, f, depth + 1, w))
            return -1;
        if (w->overflow)
            return 0;
        int nonnil = w->p[val] != CBOR_NULL;
        if (present && nonnil && f->key < 32)
            *present |= (uint32_t)1 << f->key;
        if ((f->flags & CBOR_OMITEMPTY) && empty(w->p + val, w->len - val, f))
            w->len = key_len;
        else
            pairs++;
    }
    if (!w->overflow)
        w->p[start] = (uint8_t)(CBOR_MAP << 5 | pairs);
    return 0;
}

int tka_cbor_canonical(const uint8_t *in, size_t n, const struct cbor_schema *s, struct cbor_w *w,
                       uint32_t *present)
{
    struct cbor_r r = {in, n, 0};
    if (present)
        *present = 0;
    if (canonical_struct(&r, s, 1, w, present) || r.pos != n)
        return -1;
    return w->overflow ? -1 : 0;
}

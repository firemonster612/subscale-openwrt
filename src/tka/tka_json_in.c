/* Read the reference's JSON key-and-byte formats into canonical CBOR.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "proto/json.h"
#include "proto/json_value.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A JSON number or null into a uint64 at most max; -1 otherwise. */
static int number_member(const char *obj, size_t n, const char *key, uint64_t max, uint64_t *out)
{
    size_t len;
    const char *v = json_value_member(obj, n, key, &len);
    *out = 0;
    if (!v || json_value_is_null(v, len))
        return 0;
    return json_parse_u64(v, len, out) || *out > max ? -1 : 0;
}

/* Key.Meta, an object of strings, as key 12 and a CBOR map. */
static int put_meta_json(struct cbor_w *w, const char *v, size_t n)
{
    char key[TKA_META_ARENA + 1], val[TKA_META_ARENA + 1];
    size_t cursor = 0, len, count = 0;
    if (*v != '{')
        return -1;
    while (json_value_item(v, n, &cursor, &len))
        count++;
    tka_cbor_put_head(w, CBOR_UINT, TKA_KEY_CBOR_META);
    tka_cbor_put_head(w, CBOR_MAP, count);
    cursor = 0;
    for (size_t i = 0; i < count; i++) {
        const char *e = json_value_next(v, n, &cursor, key, sizeof key, &len);
        if (!e || json_value_string(e, len, val, sizeof val))
            return -1; /* a string longer than any valid key's metadata */
        tka_cbor_put_head(w, CBOR_TEXT, strlen(key));
        tka_cbor_put_raw(w, key, strlen(key));
        tka_cbor_put_head(w, CBOR_TEXT, strlen(val));
        tka_cbor_put_raw(w, val, strlen(val));
    }
    return 0;
}

size_t tka_bytes_from_json(const char *v, size_t n, uint8_t *out, size_t cap)
{
    uint8_t b[64];
    size_t len;
    struct cbor_w w = {out, cap, 0, 0};
    if (json_value_is_null(v, n))
        tka_cbor_put_raw(&w, (const uint8_t[]){CBOR_NULL}, 1);
    else if (json_value_base64(v, n, b, sizeof b, &len))
        return 0;
    else
        tka_cbor_put_bytes(&w, b, len);
    return w.overflow ? 0 : w.len;
}

size_t tka_key_from_json(const char *v, size_t n, uint8_t *out, size_t cap)
{
    uint8_t loose[TKA_META_ARENA + 128], pub[64];
    struct cbor_w w = {loose, sizeof loose, 0, 0}, canon = {out, cap, 0, 0};
    uint64_t kind, votes;
    size_t len, pub_len = 0;
    if (!json_valid(v, n) || *v != '{' || number_member(v, n, "Kind", 255, &kind) ||
        number_member(v, n, "Votes", UINT64_MAX, &votes))
        return 0;
    const char *p = json_value_member(v, n, "Public", &len);
    int has_pub = p && !json_value_is_null(p, len);
    if (has_pub && json_value_base64(p, len, pub, sizeof pub, &pub_len))
        return 0;
    size_t meta_len;
    const char *meta = json_value_member(v, n, "Meta", &meta_len);
    if (meta && json_value_is_null(meta, meta_len))
        meta = NULL;
    tka_cbor_put_head(&w, CBOR_MAP, meta ? 4 : 3);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_KEY_CBOR_KIND);
    tka_cbor_put_head(&w, CBOR_UINT, kind);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_KEY_CBOR_VOTES);
    tka_cbor_put_head(&w, CBOR_UINT, votes);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_KEY_CBOR_PUBLIC);
    if (has_pub)
        tka_cbor_put_bytes(&w, pub, pub_len);
    else
        tka_cbor_put_raw(&w, (const uint8_t[]){CBOR_NULL}, 1);
    if ((meta && put_meta_json(&w, meta, meta_len)) || w.overflow)
        return 0;
    if (tka_cbor_canonical(loose, w.len, &tka_key_schema, &canon, NULL))
        return 0;
    return canon.len;
}

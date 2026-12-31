/* Tailnet lock changes against tka/: tka.Create's genesis, the UpdateBuilder's AUMs after
 * a stored chain (co-signed when asked), node key signatures of every kind with what a
 * signature claims, and the disablement KDF. Keys and disablement values arrive as the JSON LocalAPI carries. Errors
 * reply with the reference's text, or "limit" over one of our bounds. */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "probe_tka.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include <string.h>

static struct tka_aum update;
static uint8_t out[16 * TKA_AUM_MAX], items[TKA_AUM_MAX];

/* A JSON array of keys (key) or of []byte values into items, back to back, with each
 * one's end in ends; the count, or -1 when one does not decode. */
enum {
    MAX_ITEMS = 128
};
static size_t ends[MAX_ITEMS];
static int json_items(const struct probe_req *r, const char *name, int key, size_t *len)
{
    size_t n, cursor = 0, vn;
    const char *v, *list = (const char *)probe_field(r, name, &n);
    int count = 0;
    *len = 0;
    if (!list || !json_valid(list, n))
        return -1;
    if (*list != '[') /* null: a nil slice */
        return n == 4 && !memcmp(list, "null", 4) ? 0 : -1;
    while ((v = json_value_next(list, n, &cursor, NULL, 0, &vn))) {
        size_t got = key ? tka_key_from_json(v, vn, items + *len, sizeof items - *len)
                         : tka_bytes_from_json(v, vn, items + *len, sizeof items - *len);
        if (!got || count == MAX_ITEMS)
            return -1;
        *len += got;
        ends[count++] = *len;
    }
    return count;
}

/* seed, keys and disable (JSON), ids (16 bytes). Reply: the genesis AUM. */
void probe_tka_create(const struct probe_req *r)
{
    struct tka_signer s;
    struct tka_genesis g = {0};
    char err[TKA_ERR_MAX];
    size_t n, keys_len, disable_len;
    const uint8_t *ids = probe_field(r, "ids", &n);
    probe_signer(r, "seed", &s);
    int nkeys = json_items(r, "keys", 1, &keys_len);
    if (nkeys < 0 || !ids || n != 16) {
        probe_err("invalid");
        return;
    }
    static uint8_t keys[TKA_AUM_MAX];
    memcpy(keys, items, keys_len);
    int ndisable = json_items(r, "disable", 0, &disable_len);
    if (ndisable < 0) {
        probe_err("invalid");
        return;
    }
    g = (struct tka_genesis){
        keys, items, keys_len, disable_len, (unsigned)nkeys, (unsigned)ndisable, {0, 0}};
    g.id[0] = be64(ids);
    g.id[1] = be64(ids + 8);
    int rc = tka_create(&probe_aum, &g, &s, err);
    if (rc)
        probe_tka_err(rc, err);
    else
        probe_hex(probe_aum.raw, probe_aum.len);
}

static size_t out_len;
static int emit(void *ctx, const struct tka_aum *a)
{
    (void)ctx;
    put_be16(out + out_len, a->len);
    out_len += 2;
    memcpy(out + out_len, a->raw, a->len);
    out_len += a->len;
    return out_len + TKA_AUM_MAX + 2 > sizeof out;
}

/* Co-signs each update of the batch in out by s, in place. */
static int cosign(const struct tka_signer *s)
{
    static uint8_t signed_out[sizeof out];
    size_t at = 2, len = 2;
    memcpy(signed_out, out, 2);
    for (unsigned i = 0; i < be16(out); i++) {
        size_t n = be16(out + at);
        int rc = tka_aum_load(&update, out + at + 2, n);
        if (!rc)
            rc = tka_aum_sign(&update, s);
        if (rc)
            return rc;
        put_be16(signed_out + len, update.len);
        len += 2;
        memcpy(signed_out + len, update.raw, update.len);
        len += update.len;
        at += 2 + n;
    }
    memcpy(out, signed_out, len);
    out_len = len;
    return 0;
}

/* Runs the builder's AddKey or RemoveKey for each key of a JSON list; 0 or an error. */
static int each_key(struct tka_builder *b, const struct probe_req *r, const char *name, int add,
                    char err[TKA_ERR_MAX])
{
    size_t len, at = 0;
    int n = json_items(r, name, 1, &len);
    if (n < 0) {
        fmt(err, TKA_ERR_MAX, "invalid");
        return TKA_EINVAL;
    }
    for (int i = 0; i < n; at = ends[i++]) {
        int rc = add ? tka_builder_add_key(b, items + at, ends[i] - at, err)
                     : tka_builder_remove_key(b, items + at, ends[i] - at, err);
        if (rc)
            return rc;
    }
    return 0;
}

/* seed, genesis, chain (one batch), add and remove (JSON keys), and cosign (a second seed,
 * optional). Reply: u16 count of the finalized AUMs and each one's u16 length and bytes. */
void probe_tka_update(const struct probe_req *r)
{
    static struct tka_builder b;
    struct tka_signer s, second;
    char err[TKA_ERR_MAX];
    size_t gn, cn, sn;
    const uint8_t *g = probe_field(r, "genesis", &gn), *c = probe_field(r, "chain", &cn);
    probe_signer(r, "seed", &s);
    int rc = !g || !c ? TKA_EINVAL : probe_store_open(NULL);
    if (!rc)
        rc = tka_aum_load(&probe_aum, g, gn);
    if (!rc)
        rc = tka_bootstrap(&probe_authority, &probe_store, &probe_aum);
    struct probe_batch chain = {c, cn};
    if (!rc && cn > 2)
        rc = tka_inform(&probe_authority, &probe_store, probe_batch_next, &chain);
    if (rc) {
        probe_tka_err(rc, "invalid");
        return;
    }
    b.signer = &s;
    b.aum = &update;
    b.emit = emit;
    tka_builder_start(&b, &probe_authority.state, &probe_authority.head);
    out_len = 2;
    rc = each_key(&b, r, "add", 1, err);
    if (!rc)
        rc = each_key(&b, r, "remove", 0, err);
    if (!rc)
        rc = tka_builder_finalize(&b, &probe_store, &probe_authority.head, err);
    if (rc) {
        probe_tka_err(rc, err);
        return;
    }
    put_be16(out, b.n);
    probe_signer(r, "cosign", &second);
    rc = probe_field(r, "cosign", &sn) ? cosign(&second) : 0;
    if (rc)
        probe_tka_err(rc, "invalid");
    else
        probe_hex(out, out_len);
}

/* Append the Pubkey, authorizing KeyID and wrapping key, each after a length byte.
 * 0xff stands for an absent KeyID. out already holds the first len reply bytes. */
static void reply_claims(const uint8_t *sig, size_t n, size_t len)
{
    if (!sig || !n) {
        probe_err("invalid");
        return;
    }
    struct tka_nks_claims c;
    int rc = tka_nks_claims(sig, n, &c);
    if (rc) {
        probe_tka_err(rc, "invalid");
        return;
    }
    out[len++] = c.pub_len;
    memcpy(out + len, c.pub, c.pub_len);
    len += c.pub_len;
    out[len++] = c.has_key_id ? c.key_id_len : 0xff;
    memcpy(out + len, c.key_id, c.key_id_len);
    len += c.key_id_len;
    out[len++] = c.wrap_len;
    memcpy(out + len, c.wrap, c.wrap_len);
    probe_hex(out, len + c.wrap_len);
}

/* sig: a MarshaledSignature. Reply: its claims. */
void probe_tka_nks_claims(const struct probe_req *r)
{
    size_t n;
    const uint8_t *sig = probe_field(r, "sig", &n);
    reply_claims(sig, n, 0);
}

/* old re-signed for node by seed. Reply: the new signature, then its claims. */
void probe_tka_nks_resign(const struct probe_req *r)
{
    size_t n;
    const uint8_t *old = probe_field(r, "old", &n);
    const uint8_t *node = probe_fixed(r, "node", 32);
    if (!old || !node) {
        probe_err("invalid");
        return;
    }
    struct tka_signer s;
    probe_signer(r, "seed", &s);
    size_t len = tka_nks_resign(out, sizeof out, &s, KEY_AT(struct node_public, node), old, n);
    reply_claims(out, len, len);
}

/* A signature by seed of kind (absent: direct): direct of node with wrap (absent: none),
 * rotation of node over nested, or credential of wrap. Reply: the signature, then its claims. */
void probe_tka_nks_sign(const struct probe_req *r)
{
    size_t n, len;
    const uint8_t *kind = probe_field(r, "kind", &n);
    struct tka_nks_fields f = {.kind = kind && n == 1 ? kind[0] : TKA_SIG_DIRECT};
    f.node_key = probe_field(r, "node", &len);
    f.nested = probe_field(r, "nested", &f.nested_len);
    f.wrap = probe_field(r, "wrap", &f.wrap_len);
    if ((f.node_key && len != 32) || f.wrap_len > 32) {
        probe_err("invalid");
        return;
    }
    struct tka_signer s;
    probe_signer(r, "seed", &s);
    len = tka_nks_sign(out, sizeof out, &f, &s);
    reply_claims(out, len, len);
}

/* secret. Reply: DisablementKDF(secret). */
void probe_tka_kdf(const struct probe_req *r)
{
    size_t n;
    uint8_t key[32];
    const uint8_t *secret = probe_field(r, "secret", &n);
    if (tka_disablement_kdf(key, secret ? secret : key, secret ? n : 0))
        probe_err("mmap");
    else
        probe_hex(key, 32);
}

/* Wrapped pre-auth keys and signing deeplinks against tka/: the wrapped key string, its
 * decoding and signature at login, and ValidateDeeplink's JSON. */
#include "base/bytes.h"
#include "base/key.h"
#include "probe_tka.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authkey.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"

/* key, seed and wrap (the credential key's seed). Reply: the wrapped key. */
void probe_tka_authkey_wrap(const struct probe_req *r)
{
    char key[TKA_AUTHKEY_MAX + 1], wrapped[TKA_AUTHKEY_MAX + 1];
    const uint8_t *wrap = probe_fixed(r, "wrap", 32);
    if (!probe_text(r, "key", key, sizeof key) || !probe_fixed(r, "seed", 32) || !wrap) {
        probe_err("invalid");
        return;
    }
    struct tka_signer s;
    probe_signer(r, "seed", &s);
    size_t len = tka_wrap_authkey(wrapped, sizeof wrapped, key, &s, wrap);
    if (!len)
        probe_err("limit");
    else
        probe_hex((const uint8_t *)wrapped, len);
}

/* wrapped and node. Reply: the auth key's length (u16), then the signature for node,
 * or SignByCredential's error text. */
void probe_tka_authkey_unwrap(const struct probe_req *r)
{
    char key[TKA_AUTHKEY_MAX + 1];
    uint8_t out[2 + TKA_NKS_MAX];
    const uint8_t *node = probe_fixed(r, "node", 32);
    if (!probe_text(r, "wrapped", key, sizeof key) || !node) {
        probe_err("invalid");
        return;
    }
    struct tka_authkey a;
    size_t len =
        tka_authkey_sign(key, KEY_AT(struct node_public, node), out + 2, sizeof out - 2, &a);
    put_be16(out, a.key_len);
    if (a.failed)
        probe_err(a.why);
    else
        probe_hex(out, 2 + len);
}

/* url and id (StateID1, big-endian). Reply: DeeplinkValidationResult as compact JSON. */
void probe_tka_deeplink(const struct probe_req *r)
{
    static char out[16384];
    size_t n, len;
    const uint8_t *url = probe_field(r, "url", &n), *id = probe_field(r, "id", &len);
    if (!url || !id || len != 8) {
        probe_err("invalid");
        return;
    }
    if (n > TKA_DEEPLINK_MAX) {
        probe_err("limit");
        return;
    }
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    tka_deeplink_json(&w, (const char *)url, n, be64(id));
    if (w.overflow)
        probe_err("overflow");
    else
        probe_hex((const uint8_t *)out, w.len);
}

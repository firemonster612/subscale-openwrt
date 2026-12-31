/* Re-signing a hostile rotation chain whose re-signed links outgrow TKA_NKS_MAX fails
 * instead of overflowing the link buffer, however large the caller's output. */
#include "../support/check.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_cbor_internal.h"
#include "tka/tka_internal.h"
#include "tka/tka_sign.h"
#include <string.h>

static void put_level(struct cbor_w *w, unsigned kind, const void *pub, size_t pub_len)
{
    tka_cbor_put_head(w, CBOR_MAP, 3);
    tka_cbor_put_head(w, CBOR_UINT, TKA_NKS_CBOR_SIG_KIND);
    tka_cbor_put_head(w, CBOR_UINT, kind);
    tka_cbor_put_head(w, CBOR_UINT, TKA_NKS_CBOR_PUBKEY);
    tka_cbor_put_bytes(w, pub, pub_len);
}

int main(void)
{
    static uint8_t old[TKA_NKS_MAX], out[16 * TKA_AUM_MAX], big[3505];
    struct cbor_w w = {old, sizeof old, 0, 0};
    /* 14 rotations of node keys, a 15th with a 1-byte Pubkey, then a direct signature
     * padded so the whole chain is exactly TKA_NKS_MAX bytes. */
    for (unsigned k = 0; k < 14; k++) {
        const uint8_t pub[34] = {'n', 'p', (uint8_t)(k + 1)};
        put_level(&w, TKA_SIG_ROTATION, pub, sizeof pub);
        tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_NESTED);
    }
    put_level(&w, TKA_SIG_ROTATION, "x", 1);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_NESTED);
    put_level(&w, TKA_SIG_DIRECT, "y", 1);
    tka_cbor_put_head(&w, CBOR_UINT, TKA_NKS_CBOR_SIGNATURE);
    memset(big, 0x41, sizeof big);
    tka_cbor_put_bytes(&w, big, sizeof big);
    CHECK(!w.overflow && w.len == TKA_NKS_MAX);
    struct tka_nks parsed;
    CHECK(!tka_nks_parse(&parsed, old, w.len) && parsed.n == 16);

    struct tka_signer s;
    memset(s.seed, 7, sizeof s.seed);
    crypto_ed25519_pubkey(s.pub.b, s.seed);
    struct node_public node;
    memset(node.b, 9, sizeof node.b);
    CHECK(!tka_nks_resign(out, sizeof out, &s, &node, old, w.len));
    return 0;
}

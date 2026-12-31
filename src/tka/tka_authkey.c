/* Wrapped pre-auth keys: TailnetLockWrapPreauthKey's "<key>--TL<signature>-<private key>",
 * where the signature is a SigCredential certifying a fresh ed25519 key and both parts are
 * base64 without padding; and at login DecodeWrappedAuthkey with SignByCredential, which
 * signs the node key with that ed25519 key as a SigRotation over the credential.
 * Ported from Tailscale v1.104.7 ipn/ipnlocal/tailnet-lock.go and tka/sig.go,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "tka/tka_authkey.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/key.h"
#include "crypto/crypto.h"
#include "tka/tka.h"
#include "tka/tka_internal.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int raw_unbase64(uint8_t *out, size_t cap, const char *s, size_t n, size_t *len)
{
    return n > TKA_AUTHKEY_MAX ? -1 : base64_decode_as(out, cap, s, n, len, BASE64_RAW_STD);
}

size_t tka_wrap_authkey(char *out, size_t cap, const char *key, const struct tka_signer *s,
                        const uint8_t wrap_seed[32])
{
    uint8_t priv[64], sig[TKA_NKS_DIRECT_MAX];
    char sig_text[TKA_NKS_DIRECT_MAX * 4 / 3 + 4], priv_text[90];
    memcpy(priv, wrap_seed, 32);
    crypto_ed25519_pubkey(priv + 32, wrap_seed);
    struct tka_nks_fields f = {.kind = TKA_SIG_CREDENTIAL, .wrap = priv + 32, .wrap_len = 32};
    size_t n = tka_nks_sign(sig, sizeof sig, &f, s);
    base64_encode_as(sig_text, sig, n, BASE64_RAW_STD);
    base64_encode_as(priv_text, priv, sizeof priv, BASE64_RAW_STD);
    crypto_wipe(priv, sizeof priv);
    size_t len = fmt(out, cap, "%s--TL%s-%s", key, sig_text, priv_text);
    crypto_wipe(priv_text, sizeof priv_text);
    return n && len < cap ? len : 0;
}

enum {
    /* What base64 of a key's whole length decodes to: the credential, and the private key at
     * any length (Sign checks it). */
    DECODED_MAX = TKA_AUTHKEY_MAX * 3 / 4 + 3
};
/* A wrapped key's parts: the credential's bytes and parse, and the private key. */
struct wrapped {
    uint8_t sig[DECODED_MAX], priv[DECODED_MAX];
    size_t sig_len, priv_len;
    struct tka_nks nks;
};
/* DecodeWrappedAuthkey: 1 with the credential and private key, or 0 with why it is not
 * used (NULL when there is no "--TL" at all). */
static int decode(const char *key, struct tka_authkey *a, struct wrapped *w)
{
    const char *suffix = strstr(key, "--TL"), *dash = suffix ? strchr(suffix + 4, '-') : NULL;
    a->why = NULL;
    if (!suffix)
        return 0;
    a->key_len = (size_t)(suffix - key);
    if (!dash)
        a->why = "decoding wrapped auth-key: did not find delimiter";
    else if (raw_unbase64(w->sig, DECODED_MAX, suffix + 4, (size_t)(dash - suffix - 4),
                          &w->sig_len))
        a->why = "decoding wrapped auth-key: signature decode: illegal base64 data";
    else if (raw_unbase64(w->priv, DECODED_MAX, dash + 1, strlen(dash + 1), &w->priv_len))
        a->why = "decoding wrapped auth-key: priv decode: illegal base64 data";
    else if (tka_nks_parse(&w->nks, w->sig, w->sig_len))
        a->why = "decoding wrapped auth-key: signature: invalid";
    if (a->why)
        a->key_len = strlen(key);
    return !a->why;
}

size_t tka_authkey_sign(const char *key, const struct node_public *node_key, uint8_t *nks,
                        size_t cap, struct tka_authkey *a)
{
    struct wrapped w;
    size_t n = 0;
    w.sig_len = w.priv_len = 0;
    a->key_len = strlen(key);
    a->failed = 0;
    if (!decode(key, a, &w)) {
        crypto_wipe(w.priv, sizeof w.priv); /* decoded even when the credential is not */
        return 0;
    }
    unsigned kind = w.nks.lv[0].kind;
    static const char *const kinds[] = {"invalid", "direct", "rotation"};
    a->failed = 1;
    if (kind != TKA_SIG_CREDENTIAL && kind < 3) {
        fmt(a->text, sizeof a->text, "wrapped signature must be a credential, got %s", kinds[kind]);
    } else if (kind != TKA_SIG_CREDENTIAL) {
        fmt(a->text, sizeof a->text, "wrapped signature must be a credential, got Sig?<%u>", kind);
    } else if (w.priv_len != 64) { /* the reference's ed25519.Sign panics */
        fmt(a->text, sizeof a->text,
            "ed25519: bad private key: ed25519: bad private key length: %zu", w.priv_len);
    } else {
        struct tka_signer s;
        memcpy(s.seed, w.priv, 32);
        memcpy(s.pub.b, w.priv + 32, 32);
        struct tka_nks_fields f = {.kind = TKA_SIG_ROTATION,
                                   .node_key = node_key->b,
                                   .nested = w.sig,
                                   .nested_len = w.sig_len};
        n = tka_nks_sign(nks, cap, &f, &s);
        crypto_wipe(&s, sizeof s);
        a->failed = !n;
        if (!n)
            fmt(a->text, sizeof a->text, TKA_LIMIT_TEXT(TKA_LIMIT_NKS));
    }
    crypto_wipe(w.priv, sizeof w.priv);
    a->why = a->failed ? a->text : NULL;
    return n;
}

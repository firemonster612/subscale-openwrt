/* Wrapped pre-auth keys: TailnetLockWrapPreauthKey, a write of the change table that has
 * the request's lock key sign a credential for a fresh ed25519 key and appends both to the
 * pre-auth key; and at login the NodeKeySignature controlclient.Direct sends: the old key's
 * signature re-signed for a new key when control asked (ResignNKS), else a wrapped key's
 * (DecodeWrappedAuthkey, then SignByCredential of the node key control registers).
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "base/random.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json_value.h"
#include "tka/tka.h"
#include "tka/tka_authkey.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(TKA_AUTHKEY_MAX + 1 == CONTROL_AUTHKEY_MAX, "a wrapped key fits control's");
#define LIMIT_WRAPPED TKA_LIMIT_TEXT("wrapped auth key size (%d bytes)")

/* The request, in the change's buffer: the pre-auth key (NUL-terminated) and the lock key
 * (key.NLPrivate: seed and public key). */
static struct {
    const char *key;
    const uint8_t *priv;
} ipn_tka_wrap;

/* What string_member returns instead of a length. */
enum {
    MEMBER_INVALID = -1, /* not a string, or holds a NUL byte */
    MEMBER_TOO_LONG = -2 /* does not fit */
};

/* A JSON string member (absent or null: "") into out[0..cap); its length, or MEMBER_INVALID
 * or MEMBER_TOO_LONG. */
static long string_member(const char *b, size_t n, const char *name, char *out, size_t cap)
{
    size_t len;
    const char *v = json_value_member(b, n, name, &len);
    *out = 0;
    if (!v || json_value_is_null(v, len))
        return 0;
    if (*v != '"')
        return MEMBER_INVALID;
    if (json_value_string_n(v, len, out, cap, &len))
        return MEMBER_TOO_LONG;
    return memchr(out, 0, len) ? MEMBER_INVALID : (long)len;
}

static enum ipn_tka_result wrapped_too_large(void)
{
    char text[96];
    fmt(text, sizeof text, LIMIT_WRAPPED, TKA_AUTHKEY_MAX);
    return ipn_tka_parse_failed(IPN_TKA_CHANGE_FAILED, text);
}

enum ipn_tka_result ipn_tka_wrap_parse(const char *b, size_t n)
{
    char key[TKA_AUTHKEY_MAX + 1], priv[136];
    uint8_t k[64];
    long kn = string_member(b, n, "TSKey", key, sizeof key);
    if (kn < 0)
        return kn == MEMBER_TOO_LONG ? wrapped_too_large() : IPN_TKA_CHANGE_BAD_REQUEST;
    int bad = string_member(b, n, "TKAKey", priv, sizeof priv) < 0 || ipn_nl_key_decode(k, priv);
    if (!bad) {
        ipn_tka_wrap.key = (const char *)ipn_tka_raw_parse(key, (size_t)kn + 1);
        ipn_tka_wrap.priv = ipn_tka_raw_parse((const char *)k, sizeof k);
    }
    crypto_wipe(k, sizeof k);
    crypto_wipe(priv, sizeof priv);
    if (bad)
        return IPN_TKA_CHANGE_BAD_REQUEST;
    return ipn_tka_wrap.key && ipn_tka_wrap.priv ? IPN_TKA_CHANGE_DONE : wrapped_too_large();
}

void ipn_tka_wrap_run(void)
{
    static char wrapped[TKA_AUTHKEY_MAX + 1];
    struct tka_signer s;
    uint8_t seed[32];
    char tlpub[80];
    if (!ipn_tka_active()) {
        ipn_tka_change_fail(IPN_TKA_NOT_ACTIVE);
        return;
    }
    memcpy(s.seed, ipn_tka_wrap.priv, 32);
    memcpy(s.pub.b, ipn_tka_wrap.priv + 32, 32);
    random_bytes(seed, sizeof seed);
    size_t n = tka_wrap_authkey(wrapped, sizeof wrapped, ipn_tka_wrap.key, &s, seed);
    fmt_key(tlpub, "tlpub:", s.pub.b);
    crypto_wipe(&s, sizeof s);
    crypto_wipe(seed, sizeof seed);
    if (!n) {
        ipn_tka_change_fail(LIMIT_WRAPPED, TKA_AUTHKEY_MAX);
        return;
    }
    log_printf("Generated tailnet-lock credential signature using %s", tlpub);
    ipn_tka_change_end(IPN_TKA_CHANGE_DONE, wrapped, n);
    crypto_wipe(wrapped, n); /* it holds the credential's private key */
}

void ipn_tka_login(int flags, const char *authkey)
{
    static uint8_t nks[CONTROL_NKS_MAX];
    static char key[CONTROL_AUTHKEY_MAX];
    struct tka_authkey a;
    static const struct node_public node;
    if (!authkey) {
        control_login(flags, NULL);
        return;
    }
    size_t n = tka_authkey_sign(authkey, &node, nks, sizeof nks, &a);
    crypto_wipe(nks, n);
    if (a.failed) { /* doLogin fails: there is no login to start */
        log_printf("doLogin: %s", a.why);
        return;
    }
    if (a.why)
        log_printf("%s", a.why);
    fmt(key, sizeof key, "%.*s", (int)a.key_len, authkey);
    control_login(flags, key);
    crypto_wipe(key, sizeof key);
}

size_t ipn_tka_login_nks(const struct node_public *node, const uint8_t *resign, size_t resign_len,
                         uint8_t *nks, size_t cap)
{
    struct tka_authkey a;
    if (resign) { /* ResignNKS with our tailnet lock key; a failure sends none */
        struct tka_signer s;
        size_t n = ipn_tka_signer(&s) ? tka_nks_resign(nks, cap, &s, node, resign, resign_len) : 0;
        crypto_wipe(&s, sizeof s);
        if (!n)
            log_printf("Failed re-signing node-key signature");
        return n;
    }
    const char *authkey = ipn_login_authkey();
    if (!authkey[0])
        return 0;
    size_t n = tka_authkey_sign(authkey, node, nks, cap, &a);
    return a.failed ? 0 : n;
}

/* LocalBackend.TailnetLockSign, a write, and TailnetLockAffectedSigs, a read: a direct
 * signature of a node key by our lock key sent to control, and the signatures control says a
 * key made, each checked before they are listed.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/hex.h"
#include "base/key.h"
#include "base/log.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* sign's request; RotationPublic lies in the change's buffer. */
static struct {
    struct node_public node_key;
    const uint8_t *wrap;
    size_t wrap_len;
} ipn_tka_sign;
/* affected-sigs' request: the key ID. */
static struct {
    uint8_t id[IPN_TKA_KEY_ID_MAX];
    size_t len;
} ipn_tka_lookup;

/* key.NodePublic from a JSON member: absent or null is the zero key; 0 or -1. */
static int node_key_member(const char *obj, size_t n, const char *name, struct node_public *out)
{
    char text[80];
    size_t len;
    const char *v = json_value_member(obj, n, name, &len);
    *out = (struct node_public){0};
    if (!v || json_value_is_null(v, len))
        return 0;
    return json_value_string(v, len, text, sizeof text) ? -1 : key_node_parse(out, text);
}

enum ipn_tka_result ipn_tka_sign_parse(const char *b, size_t n)
{
    /* A RotationPublic longer than an ed25519 key: we refuse it. */
    return ipn_tka_bytes_parse(b, n, "RotationPublic", 32, &ipn_tka_sign.wrap,
                               &ipn_tka_sign.wrap_len) ||
            node_key_member(b, n, "NodeKey", &ipn_tka_sign.node_key)
        ? IPN_TKA_CHANGE_BAD_REQUEST
        : IPN_TKA_CHANGE_DONE;
}

void ipn_tka_sign_run(void)
{
    struct tka_signer s;
    uint8_t sig[TKA_NKS_DIRECT_MAX];
    char key[KEY_NODE_TEXT_MAX];
    if (!ipn_tka_signer(&s)) {
        ipn_tka_change_fail(IPN_TKA_MISSING_NETMAP);
        return;
    }
    struct tka_nks_fields f = {.kind = TKA_SIG_DIRECT,
                               .node_key = ipn_tka_sign.node_key.b,
                               .wrap = ipn_tka_sign.wrap,
                               .wrap_len = ipn_tka_sign.wrap_len};
    int ok = ipn_tka_active() && ipn_tka_trusted(&s);
    size_t len = ok ? tka_nks_sign(sig, sizeof sig, &f, &s) : 0;
    crypto_wipe(&s, sizeof s);
    if (!ok) {
        ipn_tka_change_fail(ipn_tka_active() ? "this node is not trusted by Tailnet Lock"
                                             : IPN_TKA_NOT_ACTIVE);
        return;
    }
    key_node_text(key, &ipn_tka_sign.node_key);
    log_printf("Generated tailnet-lock signature for %s, submitting to control plane", key);
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    json_key(w, "Signature");
    json_base64(w, sig, len, JSON_BASE64_STD);
    ipn_tka_rpc_send("/machine/tka/sign", ipn_tka_change_done_empty, ipn_tka_change_rpc_failed);
}

enum ipn_tka_result ipn_tka_affected_parse(const char *b, size_t n)
{
    if (n > sizeof ipn_tka_lookup.id)
        return IPN_TKA_CHANGE_BAD_REQUEST; /* LocalAPI refuses it first */
    memcpy(ipn_tka_lookup.id, b, n);
    ipn_tka_lookup.len = n;
    return IPN_TKA_CHANGE_DONE;
}

/* Checks signature i, a JSON base64 string, against the requested key ID; it is decoded into
 * the helper's scratch. 0 or -1. */
static int check_affected(unsigned i, const char *v, size_t n)
{
    uint8_t *sig = ipn_tka_rpc_scratch(IPN_TKA_READ_LEASE);
    struct tka_nks_claims c;
    char want[2 * IPN_TKA_KEY_ID_MAX + 1], got[2 * 32 + 1];
    size_t len;
    if (json_value_base64(v, n, sig, TKA_AUM_MAX, &len) || tka_nks_claims(sig, len, &c)) {
        ipn_tka_change_fail("failed decoding signature %u: invalid signature", i);
        return -1;
    }
    if (!c.has_key_id) {
        ipn_tka_change_fail("extracting SigID from signature %u: invalid signature", i);
        return -1;
    }
    if (c.key_id_len != ipn_tka_lookup.len ||
        memcmp(c.key_id, ipn_tka_lookup.id, ipn_tka_lookup.len) != 0) {
        hex_encode_upper(got, c.key_id, c.key_id_len);
        hex_encode_upper(want, ipn_tka_lookup.id, ipn_tka_lookup.len);
        ipn_tka_change_fail("got signature with keyID %s from request for %s", got, want);
        return -1;
    }
    const uint8_t *node = tka_node_key(c.pub, c.pub_len);
    if (!node) {
        ipn_tka_change_fail("failed decoding pubkey for signature %u: invalid node key", i);
        return -1;
    }
    if (tka_node_key_authorized(&ipn_tka_authority()->state, KEY_AT(struct node_public, node), sig,
                                len, NULL)) {
        ipn_tka_change_fail("signature %u is not valid: signature does not verify", i);
        return -1;
    }
    return 0;
}

static void affected(const char *body, size_t n)
{
    size_t len, cursor = 0, vn;
    const char *v, *list = json_value_member(body, n, "Signatures", &len);
    if (!ipn_tka_active()) {
        ipn_tka_change_fail(IPN_TKA_NOT_ACTIVE);
        return;
    }
    if (!list || *list != '[') { /* null */
        ipn_tka_change_end(IPN_TKA_CHANGE_DONE, "null", 4);
        return;
    }
    for (unsigned i = 0; (v = json_value_item(list, len, &cursor, &vn)); i++)
        if (check_affected(i, v, vn))
            return;
    ipn_tka_change_end(IPN_TKA_CHANGE_DONE, list, len);
}

void ipn_tka_affected_run(void)
{
    if (!ipn_tka_active()) {
        ipn_tka_change_fail(IPN_TKA_NOT_ACTIVE);
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_READ_LEASE);
    json_key(w, "KeyID");
    json_base64(w, ipn_tka_lookup.id, ipn_tka_lookup.len, JSON_BASE64_STD);
    ipn_tka_rpc_send("/machine/tka/affected-sigs", affected, ipn_tka_change_rpc_failed);
}

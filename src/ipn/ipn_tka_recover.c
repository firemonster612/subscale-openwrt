/* Recovering from compromised lock keys (lock revoke-keys), three writes of the change
 * table: TailnetLockGenerateRecoveryAUM, a retroactive revocation signed by our key;
 * TailnetLockCosignRecoveryAUM, which adds our signature to one; and
 * TailnetLockSubmitRecoveryAUM, which sends it to control with sync/send. LocalAPI carries
 * the AUM as its CBOR bytes; it is decoded in the shared AUM buffer and answered from there.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Our text for a bound (a TKA_LIMIT_* text) that stopped a change. */
static const char *over_limit(const char *what)
{
    static char text[96];
    fmt(text, sizeof text, TKA_LIMIT_TEXT("%s"), what);
    return text;
}

/* The request: the KeyIDs to revoke and the AUM to fork from, or the AUM to co-sign or
 * submit, in the change's buffer. */
static struct {
    struct ipn_tka_list ids;
    struct tka_hash fork;
    uint8_t has_fork;
    const uint8_t *aum;
    size_t aum_len;
} ipn_tka_recover;

enum ipn_tka_result ipn_tka_generate_parse(const char *b, size_t n)
{
    static const struct tka_hash zero;
    char text[128], err[TKA_ERR_MAX], why[TKA_ERR_MAX + 24];
    size_t len;
    ipn_tka_recover.has_fork = 0;
    if (ipn_tka_list_parse(b, n, "Keys", tka_bytes_from_json, &ipn_tka_recover.ids))
        return IPN_TKA_CHANGE_BAD_REQUEST;
    const char *v = json_value_member(b, n, "ForkFrom", &len);
    if (!v || json_value_is_null(v, len))
        return IPN_TKA_CHANGE_DONE;
    if (json_value_string_n(v, len, text, sizeof text, &len))
        return IPN_TKA_CHANGE_BAD_REQUEST;
    if (!len)
        return IPN_TKA_CHANGE_DONE;
    if (tka_hash_unmarshal(&ipn_tka_recover.fork, text, len, err)) {
        fmt(why, sizeof why, "decoding fork-from: %s", err);
        return ipn_tka_parse_failed(IPN_TKA_CHANGE_BAD_REQUEST, why);
    }
    ipn_tka_recover.has_fork =
        !tka_hash_equal(&ipn_tka_recover.fork, &zero); /* zero: the parent is found */
    return IPN_TKA_CHANGE_DONE;
}

/* The AUM of a co-sign or submit request, kept raw; it must decode, as Unserialize. */
enum ipn_tka_result ipn_tka_recovery_parse(const char *b, size_t n)
{
    ipn_tka_recover.aum_len = n;
    ipn_tka_recover.aum = n <= TKA_AUM_MAX ? ipn_tka_raw_parse(b, n) : NULL;
    if (!ipn_tka_recover.aum)
        return ipn_tka_parse_failed(IPN_TKA_CHANGE_FAILED, over_limit(TKA_LIMIT_AUM));
    int rc = tka_aum_load(ipn_tka_aum(), ipn_tka_recover.aum, n);
    const char *limit = tka_limit_reason(rc);
    if (limit)
        return ipn_tka_parse_failed(IPN_TKA_CHANGE_FAILED, over_limit(limit));
    return rc ? IPN_TKA_CHANGE_BAD_REQUEST : IPN_TKA_CHANGE_DONE;
}

/* The AUM signed by s (co-signed when it already has signatures), as the answer. */
static void sign_and_answer(struct tka_aum *a, struct tka_signer *s)
{
    int rc = tka_aum_sign(a, s);
    crypto_wipe(s, sizeof *s);
    if (rc)
        ipn_tka_change_fail("%s", over_limit(tka_limit_reason(rc)));
    else
        ipn_tka_change_end(IPN_TKA_CHANGE_DONE, (const char *)a->raw, a->len);
}

/* The active authority's signer into s: 1, or 0 once the change failed for want of either. */
static int active_signer(struct tka_signer *s)
{
    if (ipn_tka_active() && ipn_tka_signer(s))
        return 1;
    ipn_tka_change_fail("%s", ipn_tka_active() ? IPN_TKA_MISSING_NETMAP : IPN_TKA_NOT_ACTIVE);
    return 0;
}

void ipn_tka_generate_run(void)
{
    struct tka_signer s;
    char err[TKA_ERR_MAX];
    size_t len;
    if (!active_signer(&s))
        return;
    struct tka_aum *a = ipn_tka_aum();
    struct tka_revoke r = {.ids = ipn_tka_list_bytes(&ipn_tka_recover.ids, &len),
                           .our = &s.pub,
                           .fork = ipn_tka_recover.has_fork ? &ipn_tka_recover.fork : NULL,
                           .nids = ipn_tka_recover.ids.n};
    r.ids_len = len;
    if (tka_revocation(a, ipn_tka_store(), ipn_tka_authority(), &r, err)) {
        crypto_wipe(&s, sizeof s);
        ipn_tka_change_fail("%s", err);
        return;
    }
    sign_and_answer(a, &s);
}

void ipn_tka_cosign_run(void)
{
    struct tka_signer s;
    struct tka_aum *a = ipn_tka_aum();
    if (!active_signer(&s))
        return;
    int rc =
        tka_aum_load(a, ipn_tka_recover.aum, ipn_tka_recover.aum_len); /* it decoded when parsed */
    if (rc || tka_aum_signed_by(a, &s.pub)) {
        crypto_wipe(&s, sizeof s);
        ipn_tka_change_fail("%s",
                            rc ? "decoding AUM" : "this node has already signed this recovery AUM");
        return;
    }
    sign_and_answer(a, &s);
}

void ipn_tka_submit_run(void)
{
    char head[TKA_HASH_TEXT];
    struct tka_hash hash;
    struct tka_aum *a = ipn_tka_aum();
    if (!ipn_tka_active() || !ipn_have_node_key()) {
        ipn_tka_change_fail("%s", ipn_tka_active() ? IPN_TKA_NO_NODE_KEY : IPN_TKA_NOT_ACTIVE);
        return;
    }
    if (tka_aum_load(a, ipn_tka_recover.aum, ipn_tka_recover.aum_len)) {
        ipn_tka_change_fail("decoding AUM");
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    tka_aum_hash(a, &hash);
    tka_hash_text(head, &hash);
    json_key_str(w, "Head", head);
    json_key(w, "MissingAUMs");
    json_arr(w);
    ipn_tka_rpc_put_aum(w, a);
    json_arr_end(w);
    json_key_bool(w, "Interactive", 0);
    ipn_tka_rpc_send("/machine/tka/sync/send", ipn_tka_change_done_empty,
                     ipn_tka_change_rpc_failed);
}

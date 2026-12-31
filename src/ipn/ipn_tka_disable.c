/* Disabling tailnet lock with a disablement secret: LocalBackend.TailnetLockDisable, a write
 * that checks the secret and asks control (/machine/tka/disable) to turn lock off, and
 * tkaApplyDisablementLocked, the sync's step when control reports lock off and sends the
 * secret, which removes the authority. Both check the secret as Authority.ValidDisablement:
 * its DisablementKDF, computed in a child (ipn_tka_kdf.c) while the caller keeps the lease,
 * must equal one of the authority's disablement values.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const char incorrect[] = "incorrect disablement secret";
static const char no_child[] = "disablement KDF: could not start a child process";

/* The change's secret, in the change's buffer (NULL when it is longer than we take), and its
 * length as sent; what the sync does once the secret control sent is decided; and the
 * profile whose authority a running child's value is checked against. */
static struct {
    const uint8_t *secret;
    size_t n;
    void (*sync_then)(void);
    char profile[IPN_PROFILE_KEY_MAX];
} ipn_tka_disable;

/* Starts the child for the current profile's authority; 0 or -1, as ipn_tka_kdf. */
static int start_kdf(const uint8_t *secret, size_t n, ipn_tka_kdf_done *done)
{
    fmt_copy(ipn_tka_disable.profile, sizeof ipn_tka_disable.profile, ipn_tka_profile());
    return ipn_tka_kdf(secret, n, done);
}

/* Whether the authority the child was started for is still the active one: a local-disable
 * or a profile switch may have dropped it meanwhile. */
static int still_active(void)
{
    return ipn_tka_active() && !strcmp(ipn_tka_disable.profile, ipn_tka_profile());
}

enum ipn_tka_result ipn_tka_disable_parse(const char *b, size_t n)
{
    ipn_tka_disable.n = n;
    ipn_tka_disable.secret = n <= IPN_TKA_SECRET_MAX ? ipn_tka_raw_parse(b, n) : NULL;
    return IPN_TKA_CHANGE_DONE;
}

/* The change's secret checked; on a match it goes to control. */
static void checked(const uint8_t *derived, const char *why)
{
    char head[TKA_HASH_TEXT];
    if (!derived) {
        ipn_tka_change_fail("disablement KDF: %s", why);
        return;
    }
    if (!still_active() || !tka_disablement_valid(&ipn_tka_authority()->state, derived)) {
        ipn_tka_change_fail("%s", still_active() ? incorrect : IPN_TKA_NOT_ACTIVE);
        return;
    }
    if (!ipn_have_node_key()) {
        ipn_tka_change_fail(IPN_TKA_NO_NODE_KEY);
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    tka_hash_text(head, &ipn_tka_authority()->head);
    json_key_str(w, "Head", head);
    json_key(w, "DisablementSecret");
    json_base64(w, ipn_tka_disable.secret, ipn_tka_disable.n, JSON_BASE64_STD);
    ipn_tka_rpc_send("/machine/tka/disable", ipn_tka_change_done_empty, ipn_tka_change_rpc_failed);
}

void ipn_tka_disable_run(void)
{
    if (!ipn_tka_active())
        ipn_tka_change_fail(IPN_TKA_NOT_ACTIVE);
    else if (!ipn_tka_disable.secret)
        ipn_tka_change_fail(TKA_LIMIT_TEXT("%s"), IPN_TKA_LIMIT_SECRET);
    else if (start_kdf(ipn_tka_disable.secret, ipn_tka_disable.n, checked))
        ipn_tka_change_fail("%s", no_child);
}

static void disablement_failed(const char *why)
{
    log_printf("Disablement failed, leaving TKA enabled. Error: %s", why);
}

/* Control's secret checked; on a match the authority is removed. */
static void applied(const uint8_t *derived, const char *why)
{
    char text[96];
    if (!derived) {
        fmt(text, sizeof text, "disablement KDF: %s", why);
        disablement_failed(text);
    } else if (!still_active()) {
        /* disabled locally, or another profile, meanwhile */
    } else if (!tka_disablement_valid(&ipn_tka_authority()->state, derived)) {
        disablement_failed(incorrect);
    } else if (ipn_tka_disabled()) {
        disablement_failed("deleting TKA state: could not remove the state directory");
    }
    ipn_tka_disable.sync_then();
}

void ipn_tka_apply_disablement(const char *v, size_t n, void (*then)(void))
{
    uint8_t secret[IPN_TKA_SECRET_MAX];
    size_t len = 0;
    const char *why = NULL;
    if (v && !json_value_is_null(v, n) && json_value_base64(v, n, secret, sizeof secret, &len))
        why = TKA_LIMIT_TEXT(IPN_TKA_LIMIT_SECRET) ", or the secret is not base64";
    else {
        ipn_tka_disable.sync_then = then;
        if (start_kdf(secret, len, applied))
            why = no_child;
    }
    crypto_wipe(secret, sizeof secret); /* a failed decode may have written part of it */
    if (why) {
        disablement_failed(why);
        then();
    }
}

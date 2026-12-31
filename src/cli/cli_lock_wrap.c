/* Wrapping a pre-auth key (lock sign tskey-auth-..., and the deprecated lock tskey-wrap),
 * after cmd/tailscale/cli/tailnet-lock.go: a fresh lock key, which the daemon trusts through
 * tka/modify with metadata naming the purpose, signs a credential that tka/wrap-preauth-key
 * appends to the key, and the wrapped key is printed.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/lit.h"
#include "base/random.h"
#include "cli/cli.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_lock.h"
#include "cli/cli_out.h"
#include "cli/cli_status.h"
#include "crypto/crypto.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

enum {
    STABLE_ID_MAX = 256
};

/* tka/modify adding the new key, with the metadata wrapAuthKey sets (a map, so in key
 * order). */
struct trust_body {
    const struct nl_public *pub;
    const char *stable; /* the auth key's stable ID, or NULL */
    const char *now, *self_id;
};
static void write_trust(struct json_w *w, const void *ctx)
{
    const struct trust_body *b = ctx;
    json_key(w, "AddKeys");
    json_arr(w);
    json_obj(w);
    json_key_u64(w, "Kind", 1);
    json_key_u64(w, "Votes", 1);
    json_key(w, "Public");
    json_base64(w, b->pub->b, sizeof b->pub->b, JSON_BASE64_STD);
    json_key(w, "Meta");
    json_obj(w);
    if (b->stable)
        json_key_str(w, "authkey_stableid", b->stable);
    json_key_str(w, "purpose", "pre-auth key");
    json_key_str(w, "wrapper_createtime", b->now);
    json_key_str(w, "wrapper_stableid", b->self_id);
    json_obj_end(w);
    json_obj_end(w);
    json_arr_end(w);
    json_key(w, "RemoveKeys");
    json_null(w);
}
/* 0 or cli_fail's 1. */
static int trust(const struct nl_public *pub, const char *key, const char *self_id)
{
    static const char prefix[] = "tskey-auth-";
    const struct cli_lock_request q = {"tka/modify", 204, "error: "};
    char now[24], stable[STABLE_ID_MAX];
    struct lc_response r;
    const char *rest = key + strlen(prefix), *dash = strchr(rest, '-');
    int has_stable = !strncmp(key, prefix, strlen(prefix)) && dash && dash > rest;
    fmt(stable, sizeof stable, "%.*s", has_stable ? (int)(dash - rest) : 0, rest);
    fmt(now, sizeof now, "%lld", (long long)time(NULL));
    const struct trust_body b = {pub, has_stable ? stable : NULL, now, self_id};
    return cli_lock_post(q, write_trust, &b, &r) ? cli_fail("add key failed: %s", cli_error_text())
                                                 : 0;
}

/* tka/wrap-preauth-key's body: the auth key and the new tailnet-lock private key. */
struct wrap_body {
    const char *key, *private_key;
};
static void write_wrap(struct json_w *w, const void *ctx)
{
    const struct wrap_body *b = ctx;
    json_key_str(w, "TSKey", b->key);
    json_key_str(w, "TKAKey", b->private_key);
}

/* wrapAuthKey: the new key, the wrapped key from the daemon, then the key trusted. */
static int wrap(const char *key, const char *self_id)
{
    const struct cli_lock_request q = {"tka/wrap-preauth-key", 200, "error: "};
    uint8_t priv[64];
    static const char prefix[] = "nlpriv:";
    char text[sizeof prefix - 1 + 2 * sizeof priv + 1];
    struct lc_response r;
    random_bytes(priv, 32);
    crypto_ed25519_pubkey(priv + 32, priv);
    memcpy(text, prefix, sizeof prefix - 1);
    hex_encode(text + sizeof prefix - 1, priv, sizeof priv);
    crypto_wipe(priv, 32);
    const struct wrap_body b = {key, text};
    int failed = cli_lock_post(q, write_wrap, &b, &r);
    crypto_wipe(text, sizeof text);
    if (failed)
        return cli_fail("wrapping failed: %s", cli_error_text());
    static char wrapped[1024];
    if (r.len >= sizeof wrapped) {
        crypto_wipe(r.body, r.len);
        return cli_fail("wrapping failed: wrapped key exceeds %zu bytes", sizeof wrapped - 1);
    }
    fmt(wrapped, sizeof wrapped, "%.*s", (int)r.len, r.body);
    crypto_wipe(r.body, r.len);
    int rc = trust(KEY_AT(struct nl_public, priv + 32), key, self_id);
    if (!rc) {
        cli_out(wrapped, strlen(wrapped));
        cli_out(LIT("\n"));
    }
    crypto_wipe(wrapped, sizeof wrapped);
    return rc;
}

int cli_lock_tskey_wrap(int argc, char **argv)
{
    char id[STABLE_ID_MAX];
    struct lc_response r;
    if (argc != 1)
        return cli_fail("usage: lock tskey-wrap <tailscale pre-auth key>");
    if (strstr(argv[0], "--TL"))
        return cli_fail("Error: provided key was already wrapped");
    if (lc_get(cli_status_path(CLI_STATUS_WITHOUT_PEERS), &r))
        return lc_fix_connect_error(1);
    struct cli_json_view self = cli_json_present(lc_json(&r), "Self");
    cli_json_text(self, "ID", id, sizeof id);
    return wrap(argv[0], id);
}

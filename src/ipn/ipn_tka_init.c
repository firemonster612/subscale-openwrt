/* LocalBackend.TailnetLockInit: a genesis AUM trusting the request's keys goes to control
 * with /machine/tka/init/begin, which answers with every node that needs a signature; each
 * gets a direct signature by our lock key in /machine/tka/init/finish, after which control
 * enables tailnet lock and the next netmap bootstraps every node. The authority is not
 * stored here: it arrives through that bootstrap, as in the reference.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/log.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    SUPPORT_MAX = 64 /* SupportDisablement: the CLI sends 32 bytes */
};
/* The request, in the change's buffer: the support secret is wiped when the change ends. */
static struct {
    struct ipn_tka_list keys, disable;
    const uint8_t *support;
    size_t support_len;
} ipn_tka_init;

enum ipn_tka_result ipn_tka_init_parse(const char *b, size_t n)
{
    if (ipn_tka_bytes_parse(b, n, "SupportDisablement", SUPPORT_MAX, &ipn_tka_init.support,
                            &ipn_tka_init.support_len) ||
        ipn_tka_list_parse(b, n, "Keys", tka_key_from_json, &ipn_tka_init.keys) ||
        ipn_tka_list_parse(b, n, "DisablementValues", tka_bytes_from_json, &ipn_tka_init.disable))
        return IPN_TKA_CHANGE_BAD_REQUEST;
    return ipn_tka_capable(ipn_netmap()) ? IPN_TKA_CHANGE_DONE : IPN_TKA_CHANGE_FORBIDDEN;
}

static void begin_failed(unsigned status, const char *body, size_t n, const char *limit)
{
    char text[IPN_TKA_ERROR_MAX];
    ipn_tka_rpc_error_text(text, sizeof text, status, body, n, limit);
    ipn_tka_change_fail("tka init-begin RPC: %s", text);
}

/* One TKASignInfo signed into the Signatures map; 0, -1 for a malformed one, or SIGN_FAILED. */
enum {
    SIGN_FAILED = -2
};
static int sign_node(struct json_w *w, const char *info, size_t n, const struct tka_signer *s)
{
    struct node_public node;
    uint8_t wrap[32], sig[TKA_NKS_DIRECT_MAX];
    char text[80], id[24];
    size_t len, wrap_len = 0;
    int64_t node_id;
    const char *v = json_value_member(info, n, "NodeID", &len);
    if (!v || json_parse_i64(v, len, &node_id))
        return -1;
    v = json_value_member(info, n, "NodePublic", &len);
    if (!v || json_value_string(v, len, text, sizeof text) || key_node_parse(&node, text))
        return -1;
    v = json_value_member(info, n, "RotationPubkey", &len);
    if (v && !json_value_is_null(v, len) && json_value_base64(v, len, wrap, sizeof wrap, &wrap_len))
        return -1;
    struct tka_nks_fields f = {
        .kind = TKA_SIG_DIRECT, .node_key = node.b, .wrap = wrap, .wrap_len = wrap_len};
    size_t sig_len = tka_nks_sign(sig, sizeof sig, &f, s);
    if (!sig_len)
        return SIGN_FAILED;
    fmt(id, sizeof id, "%lld", (long long)node_id);
    json_key(w, id);
    json_base64(w, sig, sig_len, JSON_BASE64_STD);
    return 0;
}

/* NeedSignatures: every node control wants signed before it enables tailnet lock. */
static void begun(const char *body, size_t n)
{
    struct tka_signer s;
    size_t len, cursor = 0, vn;
    const char *v, *list = json_value_member(body, n, "NeedSignatures", &len);
    if (!ipn_tka_signer(&s)) {
        ipn_tka_change_fail(IPN_TKA_NO_NODE_KEY);
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    json_key(w, "Signatures");
    json_obj(w);
    int bad = list && *list != '[' && !json_value_is_null(list, len);
    while (!bad && list && *list == '[' && (v = json_value_item(list, len, &cursor, &vn)))
        bad = sign_node(w, v, vn, &s);
    crypto_wipe(&s, sizeof s);
    if (bad == SIGN_FAILED) {
        ipn_tka_change_fail("generating signature: " TKA_LIMIT_TEXT("%s"), TKA_LIMIT_NKS);
        return;
    }
    if (bad) {
        ipn_tka_change_fail("tka init-begin RPC: decoding JSON: unexpected reply");
        return;
    }
    json_obj_end(w);
    if (ipn_tka_init.support_len) { /* omitempty */
        json_key(w, "SupportDisablement");
        json_base64(w, ipn_tka_init.support, ipn_tka_init.support_len, JSON_BASE64_STD);
    }
    ipn_tka_rpc_send("/machine/tka/init/finish", ipn_tka_change_done_empty,
                     ipn_tka_change_rpc_failed);
}

/* The genesis log lines, as the reference writes them. */
static void log_keys(void)
{
    log_printf("Generated genesis AUM to initialize tailnet lock, trusting the following keys:");
    for (unsigned i = 0; i < ipn_tka_init.keys.n; i++) {
        struct tka_key k;
        char err[TKA_ERR_MAX], hex[65];
        size_t len;
        const uint8_t *p = ipn_tka_list_item(&ipn_tka_init.keys, i, &len);
        if (tka_key_parse_id(p, len, &k, err))
            continue;
        hex_encode(hex, k.pub, k.pub_len);
        log_printf(" - key[%u] = tlpub:%s with %llu votes", i, hex, (unsigned long long)k.votes);
    }
}

void ipn_tka_init_run(void)
{
    struct tka_signer s;
    struct tka_genesis g = {0};
    char err[TKA_ERR_MAX];
    uint8_t ids[16];
    if (!ipn_have_node_key() || !ipn_tka_signer(&s)) {
        ipn_tka_change_fail(IPN_TKA_NO_NODE_KEY);
        return;
    }
    random_bytes(ids, sizeof ids);
    g.keys = ipn_tka_list_bytes(&ipn_tka_init.keys, &g.keys_len);
    g.disable = ipn_tka_list_bytes(&ipn_tka_init.disable, &g.disable_len);
    g.nkeys = ipn_tka_init.keys.n;
    g.ndisable = ipn_tka_init.disable.n;
    g.id[0] = le64(ids);
    g.id[1] = le64(ids + 8);
    struct tka_aum *genesis = ipn_tka_aum();
    int rc = tka_create(genesis, &g, &s, err);
    crypto_wipe(&s, sizeof s);
    if (rc) {
        ipn_tka_change_fail("tka.Create: %s", err);
        return;
    }
    log_keys();
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    json_key(w, "GenesisAUM");
    if (ipn_tka_rpc_put_aum(w, genesis)) {
        ipn_tka_change_fail("tka init-begin RPC: " TKA_LIMIT_TEXT("%s"), IPN_TKA_LIMIT_REQUEST);
        return;
    }
    ipn_tka_rpc_send("/machine/tka/init/begin", begun, begin_failed);
}

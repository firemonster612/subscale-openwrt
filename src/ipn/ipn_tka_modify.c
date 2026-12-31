/* LocalBackend.TailnetLockModify: the UpdateBuilder's AUMs adding and removing the request's
 * keys, signed by our lock key and sent to control with sync/send. They are not applied here:
 * the authority follows control's head through the next sync, as in the reference.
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
#include "tka/tka_json.h"
#include "tka/tka_sign.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* The request's keys, in the change's buffer, and the head control should reach. */
static struct {
    struct ipn_tka_list add, remove;
    struct tka_hash head;
} ipn_tka_modify;

enum ipn_tka_result ipn_tka_modify_parse(const char *b, size_t n)
{
    int bad = ipn_tka_list_parse(b, n, "AddKeys", tka_key_from_json, &ipn_tka_modify.add) ||
        ipn_tka_list_parse(b, n, "RemoveKeys", tka_key_from_json, &ipn_tka_modify.remove);
    return bad ? IPN_TKA_CHANGE_BAD_REQUEST : IPN_TKA_CHANGE_DONE;
}

static void sent(const char *body, size_t n)
{
    char text[TKA_HASH_TEXT];
    struct tka_hash head;
    size_t len;
    const char *v = json_value_member(body, n, "Head", &len);
    if (!v || json_value_string(v, len, text, sizeof text) ||
        tka_hash_parse(&head, text, strlen(text)))
        ipn_tka_change_fail("decoding control's head: invalid AUM hash");
    else if (!tka_hash_equal(&head, &ipn_tka_modify.head))
        ipn_tka_change_fail("central tka head differs from submitted AUM, try again");
    else
        ipn_tka_change_end(IPN_TKA_CHANGE_DONE, "", 0);
}

/* The UpdateBuilder's AUMs for the request's keys, each emitted into the request; 0 or an
 * error. */
static int build(struct tka_builder *b, char err[TKA_ERR_MAX])
{
    int rc = 0;
    size_t len;
    tka_builder_start(b, &ipn_tka_authority()->state, &ipn_tka_authority()->head);
    for (unsigned i = 0; !rc && i < ipn_tka_modify.add.n; i++) {
        const uint8_t *k = ipn_tka_list_item(&ipn_tka_modify.add, i, &len);
        rc = tka_builder_add_key(b, k, len, err);
    }
    for (unsigned i = 0; !rc && i < ipn_tka_modify.remove.n; i++) {
        const uint8_t *k = ipn_tka_list_item(&ipn_tka_modify.remove, i, &len);
        rc = tka_builder_remove_key(b, k, len, err);
    }
    if (!rc)
        rc = tka_builder_finalize(b, ipn_tka_store(), &ipn_tka_authority()->head, err);
    if (rc && !*err)
        fmt(err, TKA_ERR_MAX, TKA_LIMIT_TEXT("%s"), IPN_TKA_LIMIT_REQUEST);
    return rc;
}

void ipn_tka_modify_run(void)
{
    static struct tka_builder b; /* the authority's state, changed by each update */
    struct tka_signer s;
    char err[TKA_ERR_MAX], head[TKA_HASH_TEXT];
    if (!ipn_have_node_key() || !ipn_tka_signer(&s)) {
        ipn_tka_change_fail(ipn_have_node_key() ? IPN_TKA_MISSING_NETMAP : IPN_TKA_NO_NODE_KEY);
        return;
    }
    if (!ipn_tka_active() || !ipn_tka_trusted(&s)) {
        crypto_wipe(&s, sizeof s);
        ipn_tka_change_fail(ipn_tka_active() ? "this node does not have a trusted tailnet lock key"
                                             : IPN_TKA_NOT_ACTIVE);
        return;
    }
    struct json_w *w = ipn_tka_rpc_begin(IPN_TKA_WRITE_LEASE);
    tka_hash_text(head, &ipn_tka_authority()->head);
    json_key_str(w, "Head", head);
    json_key(w, "MissingAUMs");
    json_arr(w);
    b = (struct tka_builder){
        .signer = &s, .aum = ipn_tka_aum(), .emit = ipn_tka_rpc_put_aum, .ctx = w};
    int rc = build(&b, err);
    crypto_wipe(&s, sizeof s);
    b.signer = NULL;
    if (rc) {
        ipn_tka_change_fail("%s", err);
        return;
    }
    if (!b.n) {
        ipn_tka_change_end(IPN_TKA_CHANGE_DONE, "", 0); /* nothing to send */
        return;
    }
    json_arr_end(w);
    json_key_bool(w, "Interactive", 1);
    ipn_tka_modify.head = b.parent;
    ipn_tka_rpc_send("/machine/tka/sync/send", sent, ipn_tka_change_rpc_failed);
}

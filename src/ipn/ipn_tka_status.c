/* Tailnet lock as LocalAPI and c2n read it, as ipnlocal/tailnet-lock.go's TailnetLockStatus,
 * TailnetLockLog and TailnetLockVerifySigningDeeplink, and feature/tailnetlock's c2n log. The log walks the chain back from
 * the head through the store's files, one AUM at a time in ipn_tka.c's buffer.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/key.h"
#include "base/netaddr.h"
#include "crypto/key_private.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_tka.h"
#include "ipn/ipn_tka_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tka/tka.h"
#include "tka/tka_authority.h"
#include "tka/tka_json.h"
#include "tka/tka_store.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* An AUMHash, a [32]byte, which encoding/json writes as an array of numbers. */
static void put_hash(struct json_w *w, const struct tka_hash *hash)
{
    json_arr(w);
    for (unsigned i = 0; i < sizeof hash->b; i++)
        json_u64(w, hash->b[i]);
    json_arr_end(w);
}

static void put_key(struct json_w *w, const char *name, const char *prefix, const uint8_t k[32])
{
    char text[16 + 64 + 1];
    fmt_key(text, prefix, k);
    json_key_str(w, name, text);
}

/* tkaStateFromPeer as ipnstate.TKAPeer; sig is scratch for its signature. */
static void put_peer(struct json_w *w, const struct netmap *m, const struct nm_node *n,
                     uint8_t sig[TKA_NKS_MAX])
{
    json_obj(w);
    json_key_str(w, "Name", netmap_string(m, n->name));
    json_key_i64(w, "ID", n->id);
    json_key_str(w, "StableID", netmap_string(m, n->stable_id));
    json_key(w, "TailscaleIPs");
    json_arr(w);
    for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p)) {
        struct netaddr a = prefix_addr(&p->prefix);
        char ip[64];
        if (prefix_is_single(&p->prefix) && netaddr_is_tailscale(&a) &&
            !netaddr_format(&a, ip, sizeof ip))
            json_str(w, ip, strlen(ip));
    }
    json_arr_end(w);
    put_key(w, "NodeKey", "nodekey:", netmap_node_key(n)->b);
    json_key(w, "NodeKeySignature");
    tka_nks_json(w, sig, ipn_tka_key_signature(m, n, sig));
    json_obj_end(w);
}

/* VisiblePeers or FilteredPeers: the peers from first on, or null when there is no list;
 * sig is scratch for each one's signature. */
static void put_peers(struct json_w *w, const char *name, const struct netmap *m,
                      const struct nm_node *first, int list, uint8_t sig[TKA_NKS_MAX])
{
    json_key(w, name);
    if (!list) {
        json_null(w);
        return;
    }
    json_arr(w);
    for (const struct nm_node *n = first; n; n = netmap_next(m, n))
        put_peer(w, m, n, sig);
    json_arr_end(w);
}

/* ipnstate.TailnetLockStatus. While one of our bounds keeps every peer out (a state the
 * reference lacks) the lock reads as enabled, never signed, with what the authority we have
 * knows and FailClosed, the health warning, last. */
void ipn_tka_status(struct json_w *w)
{
    static const uint8_t zero[32];
    const struct ipn_prefs *p = ipn_current_prefs();
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    struct node_public node_key;
    int has_node = ipn_prefs_node_key_present(&p->persist.private_node_key);
    int has_nl = p->persist.network_lock_key.present;
    const char *fail_closed = ipn_tka_fail_closed();
    const struct tka_authority *auth = ipn_tka_authority();
    int known = has_nl && ipn_tka_active(); /* an authority to report */
    int enabled = known || fail_closed;
    uint8_t sig[TKA_NKS_MAX];
    size_t len = self ? ipn_tka_key_signature(m, self, sig) : 0;
    if (has_node)
        key_node_public(&node_key, &p->persist.private_node_key.key);
    json_obj(w);
    json_key_bool(w, "Enabled", enabled);
    json_key(w, "Head");
    if (known)
        put_hash(w, &auth->head);
    else
        json_null(w);
    put_key(w, "PublicKey", "nlpub:", has_nl ? ipn_nl_public()->b : zero);
    if (has_node)
        put_key(w, "NodeKey", "nodekey:", node_key.b);
    else {
        json_key(w, "NodeKey");
        json_null(w);
    }
    json_key(w, "NodeKeySigned");
    json_bool(w,
              known && !fail_closed && self &&
                  !tka_node_key_authorized(&auth->state, netmap_node_key(self), sig, len, NULL));
    json_key(w, "NodeKeySignature");
    if (enabled)
        tka_nks_json(w, sig, len);
    else
        json_null(w);
    json_key(w, "TrustedKeys");
    if (known)
        tka_trusted_keys_json(w, &auth->state);
    else
        json_null(w);
    put_peers(w, "VisiblePeers", m, m ? netmap_first(m, netmap_state(m)->peers) : NULL,
              enabled && m, sig);
    const struct nm_node *hidden = m ? netmap_hidden_peers(m) : NULL;
    put_peers(w, "FilteredPeers", m, hidden, enabled && hidden, sig);
    json_key_u64(w, "StateID", known ? auth->state.id1 : 0);
    if (fail_closed)
        json_key_str(w, "FailClosed", fail_closed);
    json_obj_end(w);
}

void ipn_tka_self_signature(char *out, size_t cap)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    uint8_t sig[TKA_NKS_MAX];
    size_t n = self ? ipn_tka_key_signature(m, self, sig) : 0;
    tka_nks_text(out, cap, sig, n);
}

void ipn_tka_log_start(struct ipn_tka_log_cursor *c, int64_t limit)
{
    *c = (struct ipn_tka_log_cursor){.next = ipn_tka_authority()->head};
    if (limit > 0)
        c->remaining = tka_store_chain_count(ipn_tka_store(), &c->next,
                                             limit < TKA_MAX_AUMS ? (unsigned)limit : TKA_MAX_AUMS);
}

int ipn_tka_log_step(struct json_w *w, struct ipn_tka_log_cursor *c)
{
    if (!c->remaining) {
        if (c->started)
            json_arr_end(w);
        else
            json_null(w); /* the reference's nil slice */
        return 0;
    }
    struct tka_aum *a = ipn_tka_aum();
    if (tka_store_get(ipn_tka_store(), &c->next, a)) {
        w->overflow = 1;
        return 0;
    }
    char kind[16];
    if (!c->started)
        json_arr(w);
    json_obj(w);
    json_key(w, "Hash");
    put_hash(w, &c->next);
    json_key_str(w, "Change", tka_aum_kind_name(a->kind, kind));
    json_key(w, "Raw");
    json_base64(w, a->raw, a->len, JSON_BASE64_STD);
    json_obj_end(w);
    c->started = 1;
    if (--c->remaining && !tka_aum_parent(a, &c->next))
        w->overflow = 1;
    return 1;
}

static void log_v1_messages(struct json_w *w, int64_t limit)
{
    struct tka_hash next = ipn_tka_authority()->head;
    struct tka_aum *a = ipn_tka_aum();
    while (limit > 0 && !w->overflow) {
        int rc = tka_store_get(ipn_tka_store(), &next, a);
        if (rc) {
            w->overflow = rc != TKA_ENOENT;
            break;
        }
        struct json_w before = *w;
        tka_aum_json_v1(w, a);
        if (w->overflow) {
            *w = before;
            break;
        }
        if (!tka_aum_parent(a, &next))
            break;
        limit--;
    }
}

/* tslockjsonv1.LogResponse with the newest messages that fit w: the c2n body is a fixed
 * buffer and the reference's log of up to 1000 AUMs is not. */
void ipn_tka_log_v1(struct json_w *w, int64_t limit)
{
    static const char close[] = "]}";
    json_obj(w);
    json_key_str(w, "SchemaVersion", "1");
    json_key(w, "Messages");
    json_arr(w);
    w->cap -= sizeof close - 1;
    log_v1_messages(w, limit);
    w->cap += sizeof close - 1;
    json_arr_end(w);
    json_obj_end(w);
}

/* The URL of the verify-deeplink request being answered. */
static struct {
    char url[TKA_DEEPLINK_MAX + 1];
    size_t n;
} ipn_tka_deeplink;

int ipn_tka_deeplink_request(const char *body, size_t n)
{
    size_t len;
    ipn_tka_deeplink.n = 0;
    if (!json_value_object_or_null(body, n))
        return -1;
    const char *v = json_value_member(body, n, "URL", &len);
    if (!v || json_value_is_null(v, len))
        return 0;
    if (*v != '"')
        return -1;
    if (json_value_string_n(v, len, ipn_tka_deeplink.url, sizeof ipn_tka_deeplink.url,
                            &ipn_tka_deeplink.n))
        ipn_tka_deeplink.n = sizeof ipn_tka_deeplink.url; /* longer than we take: over the bound */
    return 0;
}

void ipn_tka_verify_deeplink(struct json_w *w)
{
    if (ipn_tka_active())
        tka_deeplink_json(w, ipn_tka_deeplink.url, ipn_tka_deeplink.n,
                          ipn_tka_authority()->state.id1);
    else
        tka_deeplink_refused_json(w, IPN_TKA_NOT_ACTIVE);
}

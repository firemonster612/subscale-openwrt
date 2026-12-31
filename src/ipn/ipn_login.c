/* Node keys at login, as controlclient.Direct keeps them: persist.PrivateNodeKey, the
 * OldPrivateNodeKey it replaced, and tryingNewKey, the key a login registers (doLogin and
 * doLoginOrRegen). Control asks for each registration's keys and says when it accepted
 * them; they reach the saved prefs with the next netmap, as LocalBackend saves
 * Status.Persist. The key being tried lives only here and is wiped when dropped. Stricter
 * than doLogin: a new key control has not settled (accepted, given an auth URL or asked to
 * replace) is offered again instead of another one, since control may already hold it.
 * Ported from Tailscale v1.104.7 control/controlclient/direct.go,
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/key.h"
#include "base/log.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_sdnotify.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A node key persist may lack. */
struct optional_node_key {
    struct node_private key;
    uint8_t set;
};
/* doLogin edits a copy of persist; control's acceptance commits the copy's old key. */
static struct {
    struct optional_node_key priv, old, next_old;
    struct node_private trying;
    uint8_t knows_expiry; /* Direct.expiry: learned from this client's netmaps */
    uint8_t regen;        /* the last registration's doLogin regen */
    uint8_t retried;      /* doLoginOrRegen's one retry with a new key is spent */
    uint8_t unsettled;    /* trying is a new key control has not settled */
    char err[128];        /* the NodeKeyExpired text with a node key */
} ipn_login;
/* Persist's node key as last saved, which the engine runs with: it trails ipn_login.priv from
 * an accepted login until the netmap that saves it. */
static struct node_private ipn_login_node;

void ipn_login_forget(void)
{
    crypto_wipe(&ipn_login, sizeof ipn_login);
}

/* Loads one of p's persisted node keys into k, which ipn_login_forget left unset. */
static void load_key(struct optional_node_key *k, const struct ipn_prefs *p,
                     const struct ipn_node_private *saved)
{
    if (!p->persist.present || !ipn_prefs_node_key_present(saved))
        return;
    k->key = saved->key;
    k->set = 1;
}

void ipn_login_init(const struct ipn_prefs *p)
{
    struct node_private trying = ipn_login.trying;
    uint8_t unsettled = ipn_login.unsettled;
    ipn_login_forget();
    if (unsettled) {
        ipn_login.trying = trying;
        ipn_login.unsettled = 1;
    }
    crypto_wipe(&trying, sizeof trying);
    load_key(&ipn_login.priv, p, &p->persist.private_node_key);
    load_key(&ipn_login.old, p, &p->persist.old_private_node_key);
    ipn_login_node = ipn_login.priv.key; /* zero without a key */
}

/* doLoginOrRegen's verdict on an answer that asked for a new key: CONTROL_KEYS_SEND to
 * register again with one, or the end of this login. */
static int answer_regen(const struct control_login_attempt *a, struct control_login_keys *k)
{
    struct node_public pub;
    char text[KEY_NODE_TEXT_MAX];
    if (!a->resign_len && ipn_login.regen) {
        key_node_public(&pub, &ipn_login.trying);
        key_node_text(text, &pub);
        fmt(ipn_login.err, sizeof ipn_login.err,
            "weird: regen=true but server says NodeKeyExpired: %s", text);
        k->err = ipn_login.err;
        return CONTROL_KEYS_FAIL;
    }
    if (!ipn_login.retried) {
        ipn_login.retried = 1;
        return CONTROL_KEYS_SEND;
    }
    /* The retry's own request for a new key goes unheeded: the poll uses persist's key. */
    if (!ipn_login.priv.set) {
        k->err = "privateNodeKey is zero";
        return CONTROL_KEYS_FAIL;
    }
    key_node_public(&k->node, &ipn_login.priv.key);
    return CONTROL_KEYS_DONE;
}

/* doLogin's choice of tryingNewKey and the old key the request names. */
static void choose(const struct control_login_attempt *a, int regen)
{
    ipn_login.next_old = ipn_login.old;
    if (a->followup)
        return; /* it registers the key waiting on its auth URL */
    if (a->logout || !(regen || !ipn_login.priv.set)) {
        ipn_login.trying = ipn_login.priv.key; /* try refreshing the current key first */
        ipn_login.unsettled = 0;
        return;
    }
    ipn_login.next_old = ipn_login.priv;
    if (ipn_login.unsettled)
        return;
    log_printf("Generating a new nodekey.");
    crypto_x25519_generate(ipn_login.trying.b);
    ipn_login.unsettled = 1;
}

void ipn_login_notify_expiry(void *ctx)
{
    (void)ctx;
    if (ipn_login.knows_expiry && ipn_key_expired())
        ipn_sdnotify_status("key expired; run 'tailscale up' to authenticate");
}

int ipn_login_keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k)
{
    (void)ctx;
    if (a->must_regen) {
        ipn_login.unsettled = 0; /* control asked to replace this key */
        int rc = answer_regen(a, k);
        if (rc != CONTROL_KEYS_SEND)
            return rc;
    } else
        ipn_login.retried = 0;
    if (a->logout && !ipn_login.priv.set) {
        k->err = "no nodekey to log out";
        return CONTROL_KEYS_FAIL;
    }
    int expired = ipn_login.knows_expiry && ipn_key_expired();
    int regen =
        a->must_regen || (!a->logout && (expired || (a->flags & CONTROL_LOGIN_INTERACTIVE)));
    choose(a, regen);
    ipn_login.regen = (uint8_t)regen;
    key_node_public(&k->node, &ipn_login.trying);
    memset(&k->old, 0, sizeof k->old);
    if (ipn_login.next_old.set)
        key_node_public(&k->old, &ipn_login.next_old.key);
    /* loginOpt.OldNodeKeySignature exists only on the retry after a re-sign request. */
    int resign = a->must_regen && a->resign_len && ipn_login.next_old.set;
    k->nks_len =
        ipn_tka_login_nks(&k->node, resign ? a->resign : NULL, a->resign_len, k->nks, k->nks_cap);
    return CONTROL_KEYS_SEND;
}

void ipn_login_accepted(void *ctx, int url)
{
    (void)ctx;
    ipn_login.unsettled = 0;
    ipn_login.old = ipn_login.next_old;
    if (url)
        return; /* tryingNewKey waits for the follow-up */
    ipn_login.priv.key = ipn_login.trying;
    ipn_login.priv.set = 1;
    crypto_wipe(&ipn_login.trying, sizeof ipn_login.trying);
}

/* Persist.Equals compares keys, not their text: a zero key is no key. */
static int key_differs(const struct ipn_node_private *saved, const struct optional_node_key *key)
{
    int had = ipn_prefs_node_key_present(saved);
    return had != key->set || (had && !key_node_private_equal(&saved->key, &key->key));
}

int ipn_login_persist(struct ipn_prefs *p)
{
    ipn_login.knows_expiry = 1;
    if (!ipn_login.priv.set)
        return 0;
    int changed = !p->persist.present ||
        key_differs(&p->persist.private_node_key, &ipn_login.priv) ||
        key_differs(&p->persist.old_private_node_key, &ipn_login.old);
    p->persist.present = 1;
    p->persist.private_node_key = (struct ipn_node_private){.key = ipn_login.priv.key};
    p->persist.old_private_node_key = (struct ipn_node_private){0};
    if (ipn_login.old.set)
        p->persist.old_private_node_key.key = ipn_login.old.key;
    ipn_login_node = ipn_login.priv.key;
    return changed;
}

const struct node_private *ipn_node_key(void)
{
    return &ipn_login_node;
}

void ipn_node_public_text(char out[KEY_NODE_TEXT_MAX])
{
    struct node_public pub;
    key_node_public(&pub, &ipn_login_node);
    key_node_text(out, &pub);
}

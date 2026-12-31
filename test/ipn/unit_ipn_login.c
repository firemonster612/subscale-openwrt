/* Node keys at login (ipn_login.c) against controlclient.Direct's doLogin: each trigger for
 * a new key, the pending key across an auth URL, an abandoned login and a restart, control
 * asking twice for a new key, and logout. Control is played by calling ipn_login.c's
 * callbacks directly and publishing netmaps to the backend. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/key.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <string.h>

static struct ipn_prefs prefs;
static uint8_t nks[CONTROL_NKS_MAX];
static struct control_login_keys k;
static const uint8_t zero[32];

static int ask(unsigned flags, int followup, int must_regen, const uint8_t *resign, size_t n)
{
    const struct control_login_attempt a = {flags, 0, followup, must_regen, resign, n};
    k = (struct control_login_keys){.nks = nks, .nks_cap = sizeof nks};
    return ipn_login_keys(NULL, &a, &k);
}

/* The saved key's public half, or zero without one. */
static void saved(uint8_t pub[32], const struct ipn_node_private *key)
{
    memset(pub, 0, 32);
    if (ipn_prefs_node_key_present(key))
        crypto_x25519_base(pub, key->key.b);
}

static void netmap(void)
{
    (void)ipn_login_persist(&prefs);
}

/* The backend's netmap becomes one whose self node has key_expiry ("" for none). */
static void publish(const char *key_expiry)
{
    static struct netmap nm;
    static uint8_t arena[8192];
    char map[128];
    size_t n = key_expiry[0]
        ? fmt(map, sizeof map, "{\"Node\":{\"ID\":1,\"KeyExpiry\":\"%s\"}}", key_expiry)
        : fmt(map, sizeof map, "{\"Node\":{\"ID\":1}}");
    netmap_fixture(&nm, arena, sizeof arena, map, n);
    ipn_adopt_netmap(&nm);
}

/* Whether control's RPCs name the node key whose public half is pub. */
static int rpc_node_key_is(const uint8_t pub[32])
{
    char want[KEY_NODE_TEXT_MAX], got[KEY_NODE_TEXT_MAX];
    fmt_key(want, "nodekey:", pub);
    ipn_node_public_text(got);
    return !strcmp(got, want);
}

/* A first login makes a key; the netmap saves it; a restart registers it again. */
static void first_login(void)
{
    uint8_t pub[32], node[32];
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    ipn_login_init(&prefs);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(memcmp(k.node.b, zero, 32) && !memcmp(k.old.b, zero, 32) && !k.nks_len);
    memcpy(node, k.node.b, 32);
    ipn_login_accepted(NULL, 0);
    CHECK(!prefs.persist.present); /* saved only with the netmap */
    CHECK(ipn_login_persist(&prefs) == 1);
    saved(pub, &prefs.persist.private_node_key);
    CHECK(!memcmp(pub, node, 32) &&
          !ipn_prefs_node_key_present(&prefs.persist.old_private_node_key));
    CHECK(rpc_node_key_is(node));
    ipn_login_init(&prefs);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.node.b, node, 32) && !memcmp(k.old.b, zero, 32));
    ipn_login_accepted(NULL, 0);
    CHECK(ipn_login_persist(&prefs) == 0);
}

/* An interactive login waits on its auth URL with the new key in memory only; its
 * follow-up registers the same key; the netmap saves it with the old one. */
static void interactive(void)
{
    uint8_t before[32], pub[32], pending[32];
    saved(before, &prefs.persist.private_node_key);
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(memcmp(k.node.b, before, 32) && !memcmp(k.old.b, before, 32));
    memcpy(pending, k.node.b, 32);
    ipn_login_accepted(NULL, 1);
    saved(pub, &prefs.persist.private_node_key);
    CHECK(!memcmp(pub, before, 32));
    CHECK(ask(0, 1, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.node.b, pending, 32) && !memcmp(k.old.b, before, 32));
    ipn_login_accepted(NULL, 0);
    CHECK(ipn_login_persist(&prefs) == 1);
    saved(pub, &prefs.persist.private_node_key);
    CHECK(!memcmp(pub, pending, 32));
    saved(pub, &prefs.persist.old_private_node_key);
    CHECK(!memcmp(pub, before, 32));
}

/* An abandoned login leaves the saved key; a restart forgets the pending one and registers
 * the saved key, naming the old key saved with it. */
static void abandoned(void)
{
    uint8_t current[32], old[32];
    saved(current, &prefs.persist.private_node_key);
    saved(old, &prefs.persist.old_private_node_key);
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    ipn_login_accepted(NULL, 1);
    ipn_login_init(&prefs);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.node.b, current, 32) && !memcmp(k.old.b, old, 32));
    ipn_login_accepted(NULL, 0);
    CHECK(ipn_login_persist(&prefs) == 0);
}

/* An expired key is replaced once this client has seen the expiry in a netmap. */
static void expiry(void)
{
    uint8_t current[32];
    saved(current, &prefs.persist.private_node_key);
    publish("2020-01-01T00:00:00Z");
    ipn_login_init(&prefs);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND && !memcmp(k.node.b, current, 32));
    netmap();
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(memcmp(k.node.b, current, 32) && !memcmp(k.old.b, current, 32));
    publish("");
    ipn_login_init(&prefs); /* this attempt is dropped */
}

/* NodeKeyExpired: one retry with a new key, then an error; also at once while already
 * regenerating. Re-sign requests: one retry, then the login goes on with the saved key. */
static void must_regen(void)
{
    uint8_t current[32];
    char want[160], text[73];
    saved(current, &prefs.persist.private_node_key);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND && !memcmp(k.node.b, current, 32));
    CHECK(ask(0, 0, 1, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(memcmp(k.node.b, current, 32) && !memcmp(k.old.b, current, 32));
    fmt_key(text, "nodekey:", k.node.b);
    fmt(want, sizeof want, "weird: regen=true but server says NodeKeyExpired: %s", text);
    CHECK(ask(0, 0, 1, NULL, 0) == CONTROL_KEYS_FAIL && !strcmp(k.err, want));
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 1, NULL, 0) == CONTROL_KEYS_FAIL);

    static const uint8_t sig[] = {0xa1, 0x01, 0x01};
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(ask(0, 0, 1, sig, sizeof sig) == CONTROL_KEYS_SEND && memcmp(k.node.b, current, 32));
    CHECK(ask(0, 0, 1, sig, sizeof sig) == CONTROL_KEYS_DONE && !memcmp(k.node.b, current, 32));
    CHECK(ipn_login_persist(&prefs) == 0);
}

/* A new key control has not settled is offered again, by a superseding login, a retry and
 * after a restart of control on the same profile, until control accepts it; then a login
 * rotates away from it as usual. A profile change forgets it. */
static void unsettled(void)
{
    uint8_t first[32], pub[32];
    struct ipn_prefs fresh;
    ipn_prefs_default(&fresh, IPN_ROUTES_INPUT);
    ipn_login_forget();
    ipn_login_init(&fresh);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND && !memcmp(k.old.b, zero, 32));
    memcpy(first, k.node.b, 32);
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.node.b, first, 32) && !memcmp(k.old.b, zero, 32));
    ipn_login_init(&fresh);
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(!memcmp(k.node.b, first, 32) && !memcmp(k.old.b, zero, 32));
    ipn_login_accepted(NULL, 0);
    CHECK(ipn_login_persist(&fresh) == 1);
    saved(pub, &fresh.persist.private_node_key);
    CHECK(!memcmp(pub, first, 32));
    CHECK(ask(CONTROL_LOGIN_INTERACTIVE, 0, 0, NULL, 0) == CONTROL_KEYS_SEND);
    CHECK(memcmp(k.node.b, first, 32) && !memcmp(k.old.b, first, 32));
    ipn_login_forget();
    ipn_prefs_default(&fresh, IPN_ROUTES_INPUT);
    ipn_login_init(&fresh);
    CHECK(ask(0, 0, 0, NULL, 0) == CONTROL_KEYS_SEND && memcmp(k.node.b, first, 32));
    ipn_login_forget();
}

/* Logout names the saved key and fails without one. */
static void logout(void)
{
    uint8_t current[32];
    saved(current, &prefs.persist.private_node_key);
    const struct control_login_attempt a = {0, 1, 0, 0, NULL, 0};
    k = (struct control_login_keys){.nks = nks, .nks_cap = sizeof nks};
    CHECK(ipn_login_keys(NULL, &a, &k) == CONTROL_KEYS_SEND && !memcmp(k.node.b, current, 32));
    struct ipn_prefs none;
    ipn_prefs_default(&none, IPN_ROUTES_INPUT);
    ipn_login_init(&none);
    CHECK(!rpc_node_key_is(current)); /* nor do control's RPCs */
    CHECK(ipn_login_keys(NULL, &a, &k) == CONTROL_KEYS_FAIL &&
          !strcmp(k.err, "no nodekey to log out"));
}

int main(void)
{
    first_login();
    interactive();
    abandoned();
    expiry();
    must_regen();
    logout();
    unsettled();
    return 0;
}

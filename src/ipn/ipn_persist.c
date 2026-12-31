/* What the backend keeps across restarts and sends at login: node, machine and
 * network-lock keys, the profile's saved prefs and Persist's identity from the netmap.
 * After ipnlocal.LocalBackend and controlclient.Direct. */
#define _GNU_SOURCE
#include "base/fmt.h"
#include "base/hex.h"
#include "base/key.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

int ipn_read_saved_prefs(const char *key, struct ipn_prefs *prefs)
{
    size_t n;
    const char *saved = ipn_store_get(key, &n);
    int result = saved ? ipn_prefs_parse_saved(prefs, saved, n) : 0;
    if (result < 0)
        return -1;
    if (result > 0)
        log_printf("ipn: RelayServerStaticEndpoints too large in %s", key);
    if (!strcmp(prefs->control_url, "https://login.tailscale.com"))
        prefs->control_url[0] = 0;
    return 0;
}

int ipn_load_profile(char profile_key[IPN_PROFILE_KEY_MAX], struct ipn_prefs *prefs)
{
    /* The profile manager's defaults for a node that never logged in. */
    ipn_prefs_default(prefs, IPN_ROUTES_COMMITTED);
    prefs->logged_out = 1;
    size_t n;
    const char *current = ipn_store_get(IPN_KEY_CURRENT_PROFILE, &n);
    if (!current || n >= IPN_PROFILE_KEY_MAX || !ipn_store_get(current, NULL))
        return 0;
    struct ipn_prefs p;
    ipn_prefs_default(&p, IPN_ROUTES_STAGED);
    if (ipn_read_saved_prefs(current, &p)) {
        log_printf("ipn: invalid prefs in %s", current);
        return -1;
    }
    ipn_prefs_clone(prefs, &p, IPN_ROUTES_COMMITTED);
    fmt_copy(profile_key, IPN_PROFILE_KEY_MAX, current);
    return 0;
}

static int machine_key_parse(struct machine_private *key, const char *text)
{
    static const uint8_t zero[32];
    if (strlen(text) != 72 || memcmp(text, LIT("privkey:")) != 0 ||
        hex_decode(key->b, text + 8, 64))
        return -1;
    return crypto_equal(key->b, zero, sizeof zero) ? -1 : 0;
}

#define NL_KEY_PREFIX "nlpriv:"
int ipn_nl_key_decode(uint8_t k[64], const char *text)
{
    size_t prefix = sizeof NL_KEY_PREFIX - 1;
    if (strlen(text) != prefix + 128 || memcmp(text, NL_KEY_PREFIX, prefix) != 0)
        return -1;
    return hex_decode(k, text + prefix, 128) ? -1 : 0;
}

int ipn_lock_key_present(const struct ipn_lock_private *key)
{
    static const uint8_t zero[64];
    return !crypto_equal(key->bytes, zero, sizeof zero);
}

int ipn_nl_key(struct ipn_prefs *p, struct nl_public *pub)
{
    struct ipn_lock_private *key = &p->persist.network_lock_key;
    /* An all-zero key is key.NLPrivate's zero value: Direct.doLogin regenerates it (IsZero). */
    int created = !ipn_lock_key_present(key);
    if (created) {
        random_bytes(key->bytes, 32);
        crypto_ed25519_pubkey(key->bytes + 32, key->bytes);
        key->present = 1;
    }
    memcpy(pub->b, key->bytes + 32, sizeof pub->b);
    return created;
}

/* The machine key, and whether it is loaded or made and saved. */
static struct {
    struct machine_private key;
    int loaded;
} ipn_machine;

/* The stored machine key, or a new one saved to the store; -1 when saving it failed (key
 * still holds the new key). */
static int load_machine_key(struct machine_private *key)
{
    const char *stored = ipn_store_get(IPN_KEY_MACHINE, NULL);
    if (stored && !machine_key_parse(key, stored))
        return 0;
    char text[73];
    crypto_x25519_generate(key->b);
    fmt_key(text, "privkey:", key->b);
    return ipn_store_put(IPN_KEY_MACHINE, text, 72) ? -1 : 0;
}

void ipn_ensure_machine_key(void)
{
    if (!ipn_machine.loaded)
        ipn_machine.loaded = load_machine_key(&ipn_machine.key) == 0;
}

const struct machine_private *ipn_machine_key(void)
{
    return &ipn_machine.key;
}

void ipn_machine_public(struct machine_public *out)
{
    key_machine_public(out, ipn_machine_key());
}

void ipn_machine_key_forget(void)
{
    memset(&ipn_machine, 0, sizeof ipn_machine);
}

const char *ipn_encode_prefs(const char *profile_key, const struct ipn_prefs *p, size_t *len)
{
    static char compact[IPN_PREFS_JSON], indented[IPN_PREFS_INDENTED];
    struct json_w w;
    json_w_init(&w, compact, sizeof compact);
    ipn_prefs_write(&w, p, IPN_PREFS_RAW, NULL);
    size_t n =
        w.overflow ? (size_t)-1 : json_indent(indented, sizeof indented, compact, w.len, "\t");
    static char merged[IPN_PROFILE_STATE_MAX];
    size_t old_len = 0;
    const char *saved = ipn_store_get(profile_key, &old_len), *out = indented;
    while (saved && old_len && *saved <= ' ') {
        saved++;
        old_len--;
    }
    if (saved && old_len && *saved == '{' && n != (size_t)-1) {
        n = ipn_prefs_preserve(merged, sizeof merged, saved, old_len, indented, n);
        out = merged;
    }
    if (n == (size_t)-1) {
        log_printf("ipn: prefs too large to save");
        return NULL;
    }
    *len = n;
    return out;
}

int ipn_save_prefs(const char *profile_key, const struct ipn_prefs *p)
{
    if (!profile_key[0])
        return 0; /* prefs stay in memory until login creates a profile */
    size_t n;
    const char *out = ipn_encode_prefs(profile_key, p, &n);
    if (!out || ipn_store_put(profile_key, out, n))
        return -1;
    ipn_profile_rename(profile_key, p);
    return 0;
}

int ipn_persist_from_netmap(struct ipn_prefs *p, const struct netmap *m)
{
    const struct nm_state *s = netmap_state(m);
    const struct nm_node *self = netmap_at(m, s->self);
    if (!self)
        return 0;
    struct ipn_prefs old;
    old.persist = p->persist;
    fmt_copy(p->persist.node_id, sizeof p->persist.node_id, netmap_string(m, self->stable_id));
    const struct nm_user *u = netmap_user(m, self->user);
    if (u) {
        p->persist.user_profile.id = u->id;
        fmt_copy(p->persist.user_profile.login_name, sizeof p->persist.user_profile.login_name,
                 netmap_string(m, u->login));
        fmt_copy(p->persist.user_profile.display_name, sizeof p->persist.user_profile.display_name,
                 netmap_string(m, u->display));
        fmt_copy(p->persist.user_profile.profile_pic_url,
                 sizeof p->persist.user_profile.profile_pic_url, netmap_string(m, u->picture));
    }
    /* Only these fields were written, so they are the only ones that can differ. */
    return strcmp(old.persist.node_id, p->persist.node_id) != 0 ||
        old.persist.user_profile.id != p->persist.user_profile.id ||
        strcmp(old.persist.user_profile.login_name, p->persist.user_profile.login_name) != 0 ||
        strcmp(old.persist.user_profile.display_name, p->persist.user_profile.display_name) != 0 ||
        strcmp(old.persist.user_profile.profile_pic_url, p->persist.user_profile.profile_pic_url) !=
        0;
}

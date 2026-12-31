/* Private to src/ipn/: ipn_persist.c's key, prefs and Hostinfo helpers for the backend
 * state machine in ipn.c. */
#ifndef SUBSCALE_IPN_INTERNAL_H
#define SUBSCALE_IPN_INTERNAL_H
#include "base/key.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_state.h"
#include "prefs/ipn_prefs.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
struct netmap;

/* The current profile's state key and prefs, the one part of the backend several files
 * change in place, as LocalBackend's methods do. Each writer orders saving, the IPN bus
 * notification and the engine reconfig as its reference method does, so they share no
 * commit step:
 * - ipn.c: init loads both. Start with prefs saves a validated copy, notifies once control
 *   starts and reconfigures through the state machine; Start without prefs applies policy
 *   unsaved. NetInfo's exit node saves and reconfigures without notifying. A map refused for
 *   logging clears WantRunning, saves unless the map is cached and notifies with the error,
 *   without reconfiguring.
 * - ipn_control.c: a status sets ControlURL, WantRunning, LoggedOut, Persist and the exit
 *   node, and a first map's profile sets profile_key; it saves and notifies when one changed,
 *   then the state machine reconfigures. Starting control saves a new network-lock key alone.
 * - ipn_edit.c: saves a validated copy before adopting it (a failed save keeps the old
 *   prefs), runs the state machine, reconfigures and notifies last.
 * - ipn_session.c: a profile change replaces both unsaved, then starts; a finished logout
 *   empties profile_key once the profile is deleted.
 * - ipn_tka_change.c: a local disable saves a copy, then adopts it, without notifying or
 *   reconfiguring.
 * - ipn_cache.c: a cached map's exit node, neither saved nor notified.
 * Other files read prefs through ipn_current_prefs. */
struct ipn_backend {
    struct ipn_prefs prefs;
    char profile_key[IPN_PROFILE_KEY_MAX]; /* "" until login creates a profile */
};
extern struct ipn_backend ipn_b;
/* Publish m as the backend's netmap: a new peer set when there was none, and its key
 * expiry. */
void ipn_adopt_netmap(const struct netmap *m);
/* Tells clients the self node may have changed, its key with it. Then refuses a map whose
 * tailnet requires logging we cannot do: stops the node and returns 1. */
int ipn_announce_netmap(const struct netmap *m);
/* resetForProfileChangeLocked: unblocks engine updates, forgets the engine was live, keeps
 * the peers for status and drops the netmap with its key expiry. */
void ipn_reset_for_profile_change(void);
/* Whether engine updates wait for a login to finish (blockEngineUpdates), set on entering
 * NeedsLogin; unblock is a finished login's. */
int ipn_engine_blocked(void);
void ipn_unblock_engine(void);
/* Whether the netmap's self node key has expired. */
int ipn_key_expired(void);
#ifndef UTS_OMIT_CACHENETMAP
void ipn_cache_update(const struct netmap *m, int coalesced);
void ipn_cache_delete(const char *profile);
void ipn_cache_update_home(void);
/* At start without a kept netmap: adopt the profile's cached map, before control's first. */
void ipn_cache_start(void);
void ipn_cache_clear(void);
#else
static inline void ipn_cache_update(const struct netmap *m, int coalesced)
{
    (void)m;
    (void)coalesced;
}
static inline void ipn_cache_delete(const char *profile)
{
    (void)profile;
}
static inline void ipn_cache_update_home(void)
{
}
static inline void ipn_cache_start(void)
{
}
static inline void ipn_cache_clear(void)
{
}
#endif
/* IPN bus messages (ipn_notify.c): a new state; the current prefs, with an error or NULL;
 * an error alone; a URL to browse to; a finished login; a changed self node. */
void ipn_notify_state(enum ipn_state state);
void ipn_notify_prefs(const char *err);
void ipn_notify_error(const char *err);
void ipn_notify_browse(const char *url);
void ipn_notify_login_finished(void);
void ipn_notify_map(const struct netmap *m);
void ipn_notify_health(void);
void ipn_notify_suggested_exit(const char *id);
void ipn_notify_engine(void);
#ifndef UTS_OMIT_DRIVE
void ipn_notify_drive(const char *shares);
#endif
int ipn_state_machine(void);
/* Saves ipn_b.prefs under the current profile. */
void ipn_save_current_prefs(void);
/* The daemon's callbacks given to ipn_init; NULL in tests that give none. */
const struct ipn_cb *ipn_callbacks(void);
/* The services the daemon was built with, ended by a row without reconfig. */
const struct ipn_service *ipn_services(void);
/* The control client (ipn_control.c): LocalBackend.Start's new one, replacing a running one,
 * whose logins use authkey ("" for none); whether one runs; and whether its map polling is
 * paused (shouldPauseControlClientLocked), told to a running client when that changes. */
void ipn_control_start(const char *authkey);
void ipn_control_reset(void);
int ipn_control_running(void);
void ipn_control_set_paused(int paused);
/* The public half of the network-lock key the control client was last started with. */
const struct nl_public *ipn_nl_public(void);
/* Hostinfo (ipn_hostinfo.c): reset forgets the last one built and NetInfo and reads the OS
 * hostname, for a new backend; set_netinfo keeps the engine's NetInfo for the next build;
 * changed rebuilds Hostinfo from prefs, services and NetInfo, and sends it when control
 * runs. The last one built, and the engine's last NetInfo, as JSON. */
void ipn_hostinfo_reset(void);
void ipn_hostinfo_set_netinfo(const char *json);
void ipn_hostinfo_changed(void);
const char *ipn_hostinfo_json(void);
const char *ipn_netinfo_json(void);
/* control_login, with the backend's auth key if any, noting that a login has started. */
void ipn_begin_login(int flags);
/* The control client's login, as controlclient.Auto keeps it: AuthCantContinue; whether
 * control has logged in; the auth key Start was given, "" for none; resetAuthURLLocked; and a
 * profile change's forgetting of the URL and of the last login error's health warning. */
int ipn_login_cant_continue(void);
int ipn_control_logged_in(void);
const char *ipn_login_authkey(void);
void ipn_reset_auth_url(void);
void ipn_control_forget_login(void);
/* control_cb.ping (ipn_ping.c): answers a PingRequest, or holds a c2n one while the
 * previous c2n reply is still sending. */
int ipn_ping(void *ctx, const struct control_ping *pr);
enum {
    IPN_PING_REPLY_MAX = 1024
};
void ipn_ping_http(const char *url, const char *body, size_t len);
void ipn_reconfig(void);
/* Whether a logout waits for control; finish ends it with control's error or NULL. */
int ipn_logout_pending(void);
void ipn_shutdown_logout(void);
void ipn_session_reset(void);
void ipn_finish_logout(const char *err);
void ipn_status_retain_peers(void);
void ipn_status_reset_peers(void);

/* The reference's state-file keys (ipn.KnownProfilesStateKey, CurrentProfileStateKey and
 * MachineKeyStateKey), and the prefix of each profile's prefs key, "profile-<id>". */
#define IPN_KEY_PROFILES "_profiles"
#define IPN_KEY_CURRENT_PROFILE "_current-profile"
#define IPN_KEY_MACHINE "_machinekey"
#define IPN_PROFILE_KEY_PREFIX "profile-"
/* The id in a profile's state key; "" for NULL or any other key. */
const char *ipn_profile_id(const char *key);
/* A profile's "Key" member, its prefs key, into key: 0, or -1 when p is {0} or has none. */
int ipn_profile_key(struct ipn_profile p, char key[IPN_PROFILE_KEY_MAX]);
/* The next _profiles member name into id, in stored order: 1, or 0 at the end. Start with *cursor = 0. */
int ipn_profile_id_next(size_t *cursor, char id[IPN_PROFILE_KEY_MAX]);

/* LocalBackend's answer to a login or new profile while store.New has failed. */
#define IPN_STORE_LOGIN_REFUSED "cannot log in when state store is unhealthy"

int ipn_store_ephemeral(void);

/* The length of path's directory: up to its last slash, 0 when it has none or is
 * directly under "/". */
size_t ipn_path_dir_len(const char *path);

struct ipn_store_write {
    const char *key, *value;
    size_t len;
};
/* Applies all writes together. A failed write leaves the store as it was. */
int ipn_store_put_batch(const struct ipn_store_write *writes, size_t n);
/* Encode the first write's value directly into the store and commit the whole batch. */
int ipn_store_put_json(const struct ipn_store_write *writes, size_t n,
                       void (*encode)(struct json_w *, const void *), const void *ctx);
#ifndef UTS_OMIT_DEBUG
/* Updates the cache even when the file write fails, as FileStore.WriteState does for
 * component logging. A later successful write persists the cached value. */
void ipn_store_put_cached(const char *key, const char *value, size_t len);
#endif

/* The current profile's key and prefs from the open store, or a never-logged-in node's
 * defaults with profile_key untouched when there is none; -1 when its prefs do not parse. */
int ipn_load_profile(char profile_key[IPN_PROFILE_KEY_MAX], struct ipn_prefs *prefs);
void ipn_profile_metrics(void);
int ipn_read_saved_prefs(const char *key, struct ipn_prefs *prefs);
/* Who edits prefs. A config file's own edits pass its lock; everyone else's do not. */
enum ipn_edit_source {
    IPN_EDIT_CLIENT,
    IPN_EDIT_CONFIG
};
/* Validate preferences for the current profile and reconcile policy before publishing them. */
const char *ipn_prepare_prefs(struct ipn_prefs *p, const uint8_t *mask, const char *reason,
                              enum ipn_edit_source source);
/* ipn_edit_prefs for the config file in force (ipn_config.c). */
const char *ipn_edit_prefs_from_config(const struct ipn_prefs *p, const uint8_t *mask);
/* Node keys at login (ipn_login.c), as controlclient.Direct: init takes the saved keys when
 * control starts, keeping a new key control has not settled; forget drops that too, for
 * a profile change; keys and accepted are control_cb.login_keys and .login_accepted; persist,
 * at each netmap, lets the key's expiry count and copies the accepted keys into p's Persist
 * (1 when that changed it) and ipn_node_key. */
void ipn_login_init(const struct ipn_prefs *p);
/* The saved prefs' node key, which the engine and control's RPCs use; zero before the first
 * netmap of a login saves one. */
const struct node_private *ipn_node_key(void);
/* The public half of ipn_node_key as key.NodePublic's text, "nodekey:<hex>". */
void ipn_node_public_text(char out[KEY_NODE_TEXT_MAX]);
void ipn_login_forget(void);
void ipn_login_notify_expiry(void *ctx);
int ipn_login_keys(void *ctx, const struct control_login_attempt *a, struct control_login_keys *k);
void ipn_login_accepted(void *ctx, int url);
int ipn_login_persist(struct ipn_prefs *p);
/* The machine key (ipn_persist.c): ensure loads the stored one, or makes one and saves it,
 * until one is loaded or saved; the key, zero before that and after forget, which drops it
 * from memory for a new backend or a reset-auth that has cleared the store. */
void ipn_ensure_machine_key(void);
const struct machine_private *ipn_machine_key(void);
void ipn_machine_key_forget(void);
/* key.NLPrivate's text, "nlpriv:" + hex of the 64-byte ed25519 key (seed, then public half),
 * into k: 0, or -1 when malformed. parse also fails for the all-zero key, NLPrivate's zero
 * value. */
int ipn_nl_key_decode(uint8_t k[64], const char *text);
int ipn_lock_key_present(const struct ipn_lock_private *key);
/* The network-lock key: Direct.doLogin creates it once when Persist has none
 * (control/controlclient/direct.go). ipn owns Persist, so it does that here. Sets pub;
 * returns 1 when it created a key into p, which the caller then saves. */
int ipn_nl_key(struct ipn_prefs *p, struct nl_public *pub);
/* Borrowed encoded prefs, valid until the next save or encode. */
const char *ipn_encode_prefs(const char *profile_key, const struct ipn_prefs *p, size_t *len);
/* Saves p under the profile, keeping members this build does not know; a no-op before
 * login creates a profile (profile_key ""). 0, or -1 (logged) when it could not be written. */
int ipn_save_prefs(const char *profile_key, const struct ipn_prefs *p);
/* Copies the node's identity from the netmap into p's Persist; 1 when that changed it. */
int ipn_persist_from_netmap(struct ipn_prefs *p, const struct netmap *m);
/* Whether one of services needs a reconfig to retry what its last one failed. */
int ipn_services_retry_pending(const struct ipn_service *services);
/* ipn_exit_use.c. resolveExitNodeIPLocked: against the backend's netmap, an ExitNodeIP
 * becomes the StableID of the node holding it, and an automatic exit node the suggested one
 * (remembered as the next suggestion's favourite); 1 when that changed p. */
#ifndef UTS_OMIT_USEEXITNODE
int ipn_exit_resolve(struct ipn_prefs *p);
void ipn_exit_count_selection(const char *id);
/* Forgets the last suggestion, for a new backend or profile. */
void ipn_exit_forget_suggestion(void);
#else
/* Without exit node use nothing is resolved, as in the reference. */
static inline int ipn_exit_resolve(struct ipn_prefs *p)
{
    (void)p;
    return 0;
}
static inline void ipn_exit_count_selection(const char *id)
{
    (void)id;
}
static inline void ipn_exit_forget_suggestion(void)
{
}
#endif
/* An ExitNodeID of "auto:<expr>" asks for automatic selection by expr; "auto:any" is
 * ipn.AnyExitNode, the placeholder until a node is chosen. */
#define IPN_EXIT_AUTO_PREFIX "auto:"
#define IPN_EXIT_AUTO_ANY IPN_EXIT_AUTO_PREFIX "any"
/* The expression of an automatic exit node ID; NULL for any other ID or an empty one. */
static inline const char *ipn_exit_auto_expr(const char *id)
{
    size_t prefix = sizeof IPN_EXIT_AUTO_PREFIX - 1;
    return !strncmp(id, IPN_EXIT_AUTO_PREFIX, prefix) && id[prefix] ? id + prefix : NULL;
}
/* ipn_exit.c: adjustEditPrefsLocked's exit node rules, applied to p after the masked edit. */
void ipn_exit_adjust_edit(struct ipn_prefs *p, const struct ipn_prefs *edit, const uint8_t *mask);

void ipn_profile_rename(const char *key, const struct ipn_prefs *p);
/* Whether a profile other than the current one is named name. */
int ipn_profile_name_taken(const char *name, const char *profile_id);
const char *ipn_login_error(void);
/* The reference omits advertiseroutes along with c2n. Keep the forwarding
 * diagnostic and routing support under our c2n override, but omit this warnable. */
#if !defined(UTS_OMIT_HEALTH) && !defined(UTS_OMIT_ADVERTISEROUTES) && !defined(UTS_OMIT_C2N)
#define IPN_FORWARDING_WARNABLE 1
int ipn_forwarding_broken(void);
#else
static inline int ipn_forwarding_broken(void)
{
    return 0;
}
#endif
/* health.Tracker's builtin Warnables (ipn_health_track.c). ipn_health_state is SetIPNState,
 * including preference changes within the same state. ipn_health_check refreshes the builtins
 * and their control flags. ipn_health_map_poll is control's map_poll callback; ipn_health_reset
 * forgets the tracker's state, for a new backend (ipn_init). */
#ifndef UTS_OMIT_HEALTH
void ipn_health_state(void);
void ipn_health_check(void);
void ipn_health_map_poll(void *ctx, int in_poll);
void ipn_health_reset(void);
void ipn_health_netmap(const struct netmap *m);
#else
static inline void ipn_health_state(void)
{
}
static inline void ipn_health_check(void)
{
}
static inline void ipn_health_reset(void)
{
}
static inline void ipn_health_netmap(const struct netmap *m)
{
    (void)m;
}
#endif
/* Tailnet lock (ipn_tka.c): startup with control (the peer filter, initTKALocked), each
 * netmap (tkaSyncIfNeeded). */
#ifndef UTS_OMIT_TAILNETLOCK
void ipn_tka_start(void);
/* Apply Direct's copy of DisallowedTKAStateIDs with the rest of Status.Persist. */
int ipn_tka_control_persist(struct ipn_prefs *p);
void ipn_tka_netmap(const struct netmap *m);
/* control_login with authkey (may be NULL) as Direct.doLogin sends it: without a wrapped
 * key's suffix (ipn_tka_wrap.c). */
void ipn_tka_login(int flags, const char *authkey);
/* A registration's NodeKeySignature for node (public) into nks[0..cap): resign re-signed
 * (ResignNKS) when set, else a wrapped auth key's (SignByCredential); its length, or 0. */
size_t ipn_tka_login_nks(const struct node_public *node, const uint8_t *resign, size_t resign_len,
                         uint8_t *nks, size_t cap);
#else
/* Without tailnet lock a wrapped key goes to control whole, as tka's stub leaves it, and
 * no signature is made. */
static inline void ipn_tka_login(int flags, const char *authkey)
{
    control_login(flags, authkey);
}
static inline size_t ipn_tka_login_nks(const struct node_public *node, const uint8_t *resign,
                                       size_t resign_len, uint8_t *nks, size_t cap)
{
    (void)node;
    (void)resign;
    (void)resign_len;
    (void)nks;
    (void)cap;
    return 0;
}
static inline void ipn_tka_start(void)
{
}
static inline int ipn_tka_control_persist(struct ipn_prefs *p)
{
    (void)p;
    return 0;
}
static inline void ipn_tka_netmap(const struct netmap *m)
{
    (void)m;
}
#endif
#endif

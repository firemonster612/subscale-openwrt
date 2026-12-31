/* ipn: the backend state machine, prefs, profiles and the state file.
 * Mirrors /src/tailscale/ipn (Prefs, State, Notify, store) and
 * ipn/ipnlocal (LocalBackend). One instance per daemon, so the state is a
 * static singleton and the calls take no handle. Runs on the event loop; only
 * state file writes block. Prefs live in prefs/ipn_prefs.h; tailnet lock's interface is
 * ipn_tka.h. localapi calls down into ipn; ipn calls control and reports upward only
 * through struct ipn_cb. */
#ifndef SUBSCALE_IPN_H
#define SUBSCALE_IPN_H
#include "base/feature.h"
#include "base/key.h"
#include "control/control.h"
#include "ipn/ipn_state.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/appc_limits.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>

/* The state arena counts keys, decoded values and four length bytes per entry.
 * Preferences and the profile index use the ordinary state budget. RouteInfo has
 * additional room so its capacity does not also grow either encoding buffer. */
enum {
    IPN_PROFILE_STATE_MAX = 16384 + IPN_ROUTES_JSON + 3 * IPN_MAX_ROUTES,
    IPN_STATE_MAX = IPN_PROFILE_STATE_MAX + UTS_HAS_APPCONNECTORS * (APPC_STORE_MAX + 64)
};

enum {
    IPN_STATE_PATH_CAP = 256 /* including the terminating NUL */
};

/* A mem: path opens an empty in-memory store, ignoring the suffix. Other paths
 * open a state file, as ipn/store.FileStore: a JSON object of key to base64 value,
 * written with two-space indentation and sorted keys, replaced atomically.
 * Contents are bounded by one IPN_STATE_MAX arena; keys the skeleton does not know are
 * kept and written back unchanged. Returns 0, or -1 with an empty in-memory store. */
int ipn_store_open(const char *path);
/* Why the last ipn_store_open failed, in store.New's words; NULL while the store is healthy. */
const char *ipn_store_error(void);
/* NUL-terminated value, or NULL if absent. Valid until the next ipn_store_put. */
const char *ipn_store_get(const char *key, size_t *len);
/* Sets (value != NULL) or deletes a key; persists file stores. Returns 0 or -1. */
int ipn_store_put(const char *key, const char *value, size_t len);

/* Profiles (ipn_profile.c). LocalBackend creates one on the first login that
 * knows the user: it writes the profile's state key ("profile-<id>") to key,
 * or "" when the entry does not fit, and makes it current. */
enum {
    IPN_SESSION_ID_LEN = 16,
    IPN_PROFILE_KEY_MAX = 64
};
void ipn_profile_create(char key[IPN_PROFILE_KEY_MAX], const struct ipn_prefs *p,
                        const struct netmap *m);
/* Drops the profile prefs and index entry; the startup key stays as in the reference. */
int ipn_profile_delete(const char *key);
/* Borrowed JSON views, valid until a store write. */
struct ipn_profile {
    const char *json;
    size_t len;
};
/* Oldest first, scanning the bounded store without an array or count limit.
 * Pass {0} to begin; returns {0} at the end. A store write invalidates previous. */
struct ipn_profile ipn_profile_next(struct ipn_profile previous);
struct ipn_profile ipn_profile_get(const char *id);
/* NULL selects a new, empty profile. IDs select saved profiles. */
const char *ipn_switch_profile(const char *id);
/* LocalBackend.NewProfile: a new, empty profile, refused while the state store is unhealthy. */
const char *ipn_new_profile(void);
const char *ipn_delete_profile(const char *id);
const char *ipn_reset_auth(void);
const char *ipn_current_profile_id(void);

/* One IPN bus message, as ipn.Notify. Fields not set are null on the wire. */
struct ipn_notify {
    int state; /* enum ipn_state, or -1 */
    int prefs; /* nonzero: send ipn_current_prefs() */
    int login_finished;
    const char *err_message, *browse_to_url;
    int self_change; /* nonzero: send the netmap's self node */
    int suspended;   /* the watcher fell behind and waits for resume-ipn-bus */
    int engine;
    int initial, map_update, health;
    const char *suggested_exit;
    const char *session_peer, *session_state;
    const struct gotime *session_at;
#ifndef UTS_OMIT_DRIVE
    const char *drive_shares;
#endif
#ifndef UTS_OMIT_TAILDROP
    uint8_t incoming_files, outgoing_files, files_waiting;
#endif
};
struct json_w;
struct ipn_c2n_reply {
    const char *body;
    size_t len;
    control_post_read_fn *read;
    uint8_t pending;
};
/* A node service driven by the netmap and prefs, such as SSH or PeerAPI. The daemon
 * hands ipn the services it was built with; an omitted feature has no row. */
struct ipn_service {
    /* Called once at startup with tailscaled's --statedir and state path; may be NULL. */
    void (*init)(const char *statedir, const char *state);
    /* Applies the netmap and prefs, or stops for (NULL, NULL). Returns 1 when the
     * service's Hostinfo fields changed. */
    int (*reconfig)(const struct netmap *map, const struct ipn_prefs *prefs);
    /* Writes the service's Hostinfo fields; NULL when it has none. */
    void (*hostinfo)(struct json_w *w, const struct ipn_prefs *prefs);
    /* Whether the last reconfig failed in a way the next map should retry; may be NULL. */
    int (*retry_pending)(void);
};
struct ipn_cb {
    void (*notify)(const struct ipn_notify *n);
    const struct ipn_service *services; /* ended by a row without reconfig; may be NULL */
    /* Serves a c2n request, which it may overwrite. A pending reply calls done later.
     * Either response is held until c2n_release. An empty reply sends nothing.
     * The callback is NULL when the build omits c2n. */
    struct ipn_c2n_reply (*c2n)(uint8_t *request, size_t n, const char *url);
    void (*c2n_release)(void);
};

/* TailscaleVarRoot, where tailnet lock and the network map cache keep their files:
 * statedir, or the state file's directory when that path is absolute. "" for none. */
void ipn_set_var_root(const char *statedir, const char *state);
const char *ipn_var_root(void);
/* The machine key's public half, as NetworkMap.MachineKey. */
void ipn_machine_public(struct machine_public *out);
/* Loads the state file and the current profile. -1 after logging on failure. */
int ipn_init(const char *state_path, int tun, const struct ipn_cb *cb);
/* LocalBackend.Start: applies update (may be NULL), restarts control and runs
 * the state machine. authkey may be NULL. Returns NULL or an error message. */
const char *ipn_start(const struct ipn_prefs *update, const char *authkey);
/* StartLoginInteractive: NULL, or why login cannot start. */
const char *ipn_login_interactive(void);
/* Suggest returns a borrowed netmap node or NULL; error is NULL on success. */
#ifndef UTS_OMIT_USEEXITNODE
const struct nm_node *ipn_suggest_exit(const char **error);
const char *ipn_set_exit_enabled(int enabled);
#else
static inline const struct nm_node *ipn_suggest_exit(const char **error)
{
    *error = "feature not included in this build";
    return NULL;
}
static inline const char *ipn_set_exit_enabled(int enabled)
{
    (void)enabled;
    return NULL;
}
#endif
/* LocalBackend.CheckPrefs: NULL for valid prefs, otherwise a bounded error string. */
const char *ipn_check_prefs(const struct ipn_prefs *p);
/* LocalBackend.EditPrefs: returns NULL or an error message. */
const char *ipn_edit_prefs(const struct ipn_prefs *p, const uint8_t *mask);
/* User edit with the decoded X-Tailscale-Reason, checked against AlwaysOn policy. */
const char *ipn_edit_prefs_reason(const struct ipn_prefs *p, const uint8_t *mask,
                                  const char *reason);
/* LocalBackend.Logout. done gets NULL or an error message, possibly before
 * this returns. Only one logout is pending at a time; a second one fails. */
void ipn_logout(void (*done)(void *ctx, const char *err), void *ctx);
/* Detaches a pending completion with this context; logout itself continues. */
void ipn_logout_cancel(void *ctx);
void ipn_shutdown(void);
/* LocalBackend.DisconnectControl: stops a running control client and its map poll, keeping
 * the netmap and the login. A restart and shutdown stop it here too. */
void ipn_disconnect_control(void);
/* Engine reports, which the daemon wires to engine_cb. Status drives
 * Starting -> Running once a peer or DERP is live; endpoints go to control as
 * MapRequest.Endpoints and NetInfo into Hostinfo, as LocalBackend does. */
void ipn_engine_status(unsigned live_peers, unsigned live_derps);
void ipn_engine_peer_session(const char *id, const char *state, const struct gotime *at);
void ipn_engine_endpoints(const struct tailcfg_endpoint *eps, size_t n);
void ipn_engine_netinfo(const char *json);

/* Read side, for LocalAPI's status and prefs. */
enum ipn_state ipn_state(void);
const struct ipn_prefs *ipn_current_prefs(void);
/* Parse advertised routes in order into the shared IPN_MAX_ROUTES array. Callers may reorder
 * or edit the prefixes. The array is borrowed until the next call or return to the loop. */
struct netprefix *ipn_routes_parse(const struct ipn_prefs *p, size_t *count);
int ipn_have_node_key(void);
int ipn_tun(void);
int ipn_in_map_poll(void);
const char *ipn_auth_url(void);
const char *ipn_hostname(void);        /* the OS hostname */
const struct netmap *ipn_netmap(void); /* NULL before the first map response */
/* Keys of retained engine peers, in JSON map order, while no netmap is active. */
const struct node_public *ipn_status_next_retained_peer(const struct node_public *after);
#ifndef UTS_OMIT_DEBUG
const char *ipn_debug_action(const char *action, int64_t value);
void ipn_debug_component_restore(void);
void ipn_debug_component_log(const char *name, int64_t seconds, char *error, size_t cap);
/* Bugreport logging. Start returns whether the recording took ownership of the setting. */
int ipn_debug_record_logs_start(void);
void ipn_debug_record_logs_stop(void);
/* NetworkMap (debug current-netmap) and the peers' disco keys, as JSON written in steps that
 * each read the current netmap: a step writes the next part, advances its cursor (zeroed at
 * the start) and returns nonzero while more follow. Peers and users go one per step in ID
 * order, after the last one written. Without a netmap, a netmap step overflows w. */
struct ipn_debug_cursor {
    int64_t after; /* the ID of the last peer or user written */
    uint32_t omit;
    uint8_t part, opened, candidate;
};
int ipn_debug_netmap_step(struct json_w *w, struct ipn_debug_cursor *c, const struct netmap *m);
uint32_t ipn_debug_netmap_field(const char *name);
int ipn_debug_peer_keys_step(struct json_w *w, struct ipn_debug_cursor *c);
void ipn_debug_set_dir(const char *statedir, const char *state_path);
const char *ipn_debug_dir(void);
#else
static inline void ipn_debug_component_restore(void)
{
}
static inline void ipn_debug_set_dir(const char *statedir, const char *state_path)
{
    (void)statedir;
    (void)state_path;
}
#endif
/* The LocalAPI forwarding diagnostic assumes both exit routes. */
void ipn_check_ip_forwarding(char *out, size_t cap);
#endif

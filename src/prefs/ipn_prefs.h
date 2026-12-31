/* ipn.Prefs and MaskedPrefs: the struct, its defaults and the Prefs JSON codec, shared by
 * ipn, the engine and the CLI. Implemented in ipn_prefs.c.
 * Mirrors /src/tailscale/ipn (Prefs, MaskedPrefs). */
#ifndef SUBSCALE_IPN_PREFS_H
#define SUBSCALE_IPN_PREFS_H
#include "base/feature.h"
#include "base/key.h"
#include "base/opt_bool.h" // IWYU pragma: export
#include "proto/json.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

/* ipn.DefaultControlURL: Prefs.ControlURL when unset. */
#define TS_DEFAULT_CONTROL_URL "https://controlplane.tailscale.com"

/* Advertised routes: at most IPN_MAX_ROUTES prefixes of at most IPN_ROUTE_JSON
 * bytes each as JSON (a quoted 43-character IPv6 prefix and a comma). Every
 * buffer that carries Prefs, Hostinfo or the state file is sized from them:
 * Prefs as compact JSON and Prefs tab-indented (each route on a line two tabs
 * deep); ipn.h sizes the state file from them. */
enum {
    IPN_MAX_ROUTES = UTS_HAS_APPCONNECTORS ? 12288 : 258,
    IPN_ROUTE_JSON = 46,
    IPN_ROUTES_JSON = 2 + IPN_MAX_ROUTES * IPN_ROUTE_JSON,
    /* The relay server's 16 candidates, each up to 47 bytes as [IPv6]:port. */
    IPN_MAX_RELAY_ENDPOINTS = 16,
    IPN_RELAY_ENDPOINTS_JSON = 2 + IPN_MAX_RELAY_ENDPOINTS * 50,
    /* Every profile reads prefs saved by a build with Taildrive. */
    IPN_DRIVE_SHARES_CAP = 4096,
    IPN_PREFS_TOKEN_CAP = IPN_DRIVE_SHARES_CAP,
    IPN_PREFS_JSON =
        4096 + IPN_ROUTES_JSON + IPN_RELAY_ENDPOINTS_JSON - 256 + (IPN_DRIVE_SHARES_CAP - 512),
    IPN_PREFS_INDENTED = 6144 + IPN_ROUTES_JSON + 3 * IPN_MAX_ROUTES + IPN_RELAY_ENDPOINTS_JSON -
        256 + 3 * IPN_MAX_RELAY_ENDPOINTS + 2 * (IPN_DRIVE_SHARES_CAP - 512),
    /* AdvertiseTags as JSON, which also bounds the decoded tags together. */
    IPN_TAGS_JSON = 256,
    IPN_ADVERTISE_SERVICES_JSON = 255,
};

/* An opt.Bool field (enum opt_bool) is unset when JSON null, or omitted where omitempty. */

/* A null RelayServerPort disables the relay. Port zero binds an ephemeral port. */
struct ipn_relay_port {
    uint16_t value;
    uint8_t set;
};

struct ipn_node_private {
    struct node_private key;
};
struct ipn_lock_private {
    uint8_t bytes[64];
    uint8_t present;
};
int ipn_prefs_node_key_present(const struct ipn_node_private *key);

/* AdvertiseRoutes can hold IPN_MAX_ROUTES routes, too many to keep in every struct ipn_prefs.
 * Each prefs names a slot of the prefs module's route store instead, and the slot holds its
 * list. Struct assignment shares the slot and with it the list, so a copy may read its routes
 * but must not write them; ipn_prefs_clone gives a copy a slot of its own. A zeroed prefs has
 * no slot: its routes read as null and writing them fails. */
enum ipn_routes_slot {
    IPN_ROUTES_NONE,
    IPN_ROUTES_COMMITTED, /* the backend's prefs; in the CLI, the backend's prefs as fetched */
    IPN_ROUTES_STAGED,    /* an edit being built and checked before it commits */
    IPN_ROUTES_INPUT,     /* prefs decoded from a request or config file, before they apply */
    IPN_ROUTES_SLOTS
};

enum {
    IPN_TKA_STATE_IDS_JSON = 256
};

/* ipn.Prefs with its persist.Persist ("Config"). Strings are NUL-terminated.
 * raw_* fields hold one compact JSON value, "" meaning null: the skeleton
 * carries them through the state file and LocalAPI without interpreting them,
 * and code outside src/prefs/ reads and writes the lists through the list
 * functions below. AdvertiseRoutes is the same JSON text, kept in the route
 * store slot routes_slot names. Keys carry decoded bytes. IPN_PREFS_SCHEMA says
 * how to add a pref. */
struct ipn_prefs {
    char control_url[256];
    struct ipn_relay_port relay_server_port;
    uint8_t route_all;
    char exit_node_id[64], exit_node_ip[48], auto_exit_node[64], internal_exit_node_prior[64];
    uint8_t exit_node_allow_lan_access, corp_dns, run_ssh, run_web_client, want_running, logged_out,
        shields_up;
    char raw_advertise_tags[IPN_TAGS_JSON];
    char hostname[256];
    uint8_t notepad_urls, force_daemon, egg;
    char raw_advertise_services[IPN_ADVERTISE_SERVICES_JSON + 1];
    uint8_t sync, no_snat, no_stateful_filtering;
    int64_t netfilter_mode;
    char operator_user[64], profile_name[64];
    struct {
        uint8_t check, apply;
    } auto_update;
    struct {
        uint8_t advertise;
    } app_connector;
    uint8_t posture_checking;
    char netfilter_kind[32];
    uint8_t remote_config;
    char raw_drive_shares[IPN_DRIVE_SHARES_CAP];
    char raw_relay_server_static_endpoints[IPN_RELAY_ENDPOINTS_JSON + 1];
    struct {
        uint8_t present;
        struct ipn_node_private private_node_key, old_private_node_key;
        struct {
            int64_t id;
            char login_name[128], display_name[128], profile_pic_url[256], raw_groups[256];
        } user_profile;
        struct ipn_lock_private network_lock_key;
        char node_id[64];
        char raw_attestation_key[256];
        char raw_disallowed_tka_state_ids[IPN_TKA_STATE_IDS_JSON];
    } persist;
    enum ipn_routes_slot routes_slot;
};

/* The Prefs JSON schema, one row per field in the declaration order of ipn.Prefs
 * and persist.Persist; ipn_prefs.c expands it into the codec's field table.
 *
 * F(id, "JSONName", type, flags, member) is one field: IPF_<id> names it in
 * code, "JSONName" is the Go field name, type says how the codec reads and
 * writes it, and member is where struct ipn_prefs keeps it. O(id, "JSONName",
 * flags) opens a nested object whose rows follow up to its E(id).
 * Types and flags are defined in ipn_prefs_internal.h. IPN_T_BOOL is a bool,
 * IPN_T_OPTBOOL an opt.Bool, IPN_T_INT an int, IPN_T_STR a string, IPN_T_ADDR a normalized IP
 * string, IPN_T_PORT an optional port, IPN_T_PRIVKEY and IPN_T_NLKEY keys, IPN_T_STRLIST,
 * IPN_T_OBJLIST and IPN_T_PREFIXLIST validated JSON lists (an IPN_T_PREFIXLIST member names the
 * route store slot that holds the list), IPN_T_RAW any JSON value kept verbatim.
 * IPN_OMITEMPTY omits a zero value as Go's omitempty does; IPN_NULLABLE writes null for
 * an absent object; IPN_MASKOBJ objects take a per-member mask object
 * ("AutoUpdateSet": {"ApplySet": true}); IPN_NOMASK fields have no "<Name>Set";
 * IPN_DROP_OVERSIZED_SAVED fields too big for their member are read from a saved
 * file as null instead of failing it.
 *
 * To add a pref: add its member to struct ipn_prefs, one F row here at its
 * place in ipn.Prefs, and a nonzero default to ipn_prefs_default. For its CLI
 * flag, add an enum cli_pref entry and its row in cli_prefs.c's table naming the
 * IPF_ id. A row whose type does not match its member's C type fails to compile
 * in ipn_prefs.c, a member with no row fails schema_covers_struct in
 * test/prefs/unit_ipn_prefs.c, a flag row of the wrong kind fails to compile in
 * cli_prefs.c, and a flag missing from the catalogue fails
 * test/cli/unit_cli_catalogue.c. */
#define IPN_PREFS_SCHEMA(F, O, E) \
    F(CONTROL_URL, "ControlURL", IPN_T_STR, 0, control_url) \
    F(ROUTE_ALL, "RouteAll", IPN_T_BOOL, 0, route_all) \
    F(EXIT_NODE_ID, "ExitNodeID", IPN_T_STR, 0, exit_node_id) \
    F(EXIT_NODE_IP, "ExitNodeIP", IPN_T_ADDR, 0, exit_node_ip) \
    F(AUTO_EXIT_NODE, "AutoExitNode", IPN_T_STR, IPN_OMITEMPTY, auto_exit_node) \
    F(INTERNAL_EXIT_NODE_PRIOR, "InternalExitNodePrior", IPN_T_STR, 0, internal_exit_node_prior) \
    F(EXIT_NODE_ALLOW_LAN_ACCESS, "ExitNodeAllowLANAccess", IPN_T_BOOL, 0, \
      exit_node_allow_lan_access) \
    F(CORP_DNS, "CorpDNS", IPN_T_BOOL, 0, corp_dns) \
    F(RUN_SSH, "RunSSH", IPN_T_BOOL, 0, run_ssh) \
    F(RUN_WEB_CLIENT, "RunWebClient", IPN_T_BOOL, 0, run_web_client) \
    F(WANT_RUNNING, "WantRunning", IPN_T_BOOL, 0, want_running) \
    F(LOGGED_OUT, "LoggedOut", IPN_T_BOOL, 0, logged_out) \
    F(SHIELDS_UP, "ShieldsUp", IPN_T_BOOL, 0, shields_up) \
    F(ADVERTISE_TAGS, "AdvertiseTags", IPN_T_STRLIST, 0, raw_advertise_tags) \
    F(HOSTNAME, "Hostname", IPN_T_STR, 0, hostname) \
    F(NOTEPAD_URLS, "NotepadURLs", IPN_T_BOOL, 0, notepad_urls) \
    F(FORCE_DAEMON, "ForceDaemon", IPN_T_BOOL, IPN_OMITEMPTY, force_daemon) \
    F(EGG, "Egg", IPN_T_BOOL, IPN_OMITEMPTY, egg) \
    F(ADVERTISE_ROUTES, "AdvertiseRoutes", IPN_T_PREFIXLIST, 0, routes_slot) \
    F(ADVERTISE_SERVICES, "AdvertiseServices", IPN_T_STRLIST, 0, raw_advertise_services) \
    F(SYNC, "Sync", IPN_T_OPTBOOL, 0, sync) \
    F(NO_SNAT, "NoSNAT", IPN_T_BOOL, 0, no_snat) \
    F(NO_STATEFUL_FILTERING, "NoStatefulFiltering", IPN_T_OPTBOOL, IPN_OMITEMPTY, \
      no_stateful_filtering) \
    F(NETFILTER_MODE, "NetfilterMode", IPN_T_INT, 0, netfilter_mode) \
    F(OPERATOR_USER, "OperatorUser", IPN_T_STR, IPN_OMITEMPTY, operator_user) \
    F(PROFILE_NAME, "ProfileName", IPN_T_STR, IPN_OMITEMPTY, profile_name) \
    O(AUTO_UPDATE, "AutoUpdate", IPN_MASKOBJ) \
    F(AUTO_UPDATE_CHECK, "Check", IPN_T_BOOL, 0, auto_update.check) \
    F(AUTO_UPDATE_APPLY, "Apply", IPN_T_OPTBOOL, 0, auto_update.apply) \
    E(AUTO_UPDATE_END) \
    O(APP_CONNECTOR, "AppConnector", 0) \
    F(APP_CONNECTOR_ADVERTISE, "Advertise", IPN_T_BOOL, 0, app_connector.advertise) \
    E(APP_CONNECTOR_END) \
    F(POSTURE_CHECKING, "PostureChecking", IPN_T_BOOL, 0, posture_checking) \
    F(NETFILTER_KIND, "NetfilterKind", IPN_T_STR, 0, netfilter_kind) \
    F(REMOTE_CONFIG, "RemoteConfig", IPN_T_BOOL, 0, remote_config) \
    F(DRIVE_SHARES, "DriveShares", IPN_T_OBJLIST, 0, raw_drive_shares) \
    F(RELAY_SERVER_PORT, "RelayServerPort", IPN_T_PORT, IPN_OMITEMPTY, relay_server_port) \
    F(RELAY_SERVER_STATIC_ENDPOINTS, "RelayServerStaticEndpoints", IPN_T_ENDPOINTLIST, \
      IPN_OMITEMPTY | IPN_DROP_OVERSIZED_SAVED, raw_relay_server_static_endpoints) \
    /* An IPN_NULLABLE object keeps a presence byte at its offset; zero writes null. */ \
    F(CONFIG, "Config", IPN_T_OBJ, IPN_NULLABLE | IPN_NOMASK, persist.present) \
    F(PRIVATE_NODE_KEY, "PrivateNodeKey", IPN_T_PRIVKEY, 0, persist.private_node_key) \
    F(OLD_PRIVATE_NODE_KEY, "OldPrivateNodeKey", IPN_T_PRIVKEY, 0, persist.old_private_node_key) \
    O(USER_PROFILE, "UserProfile", 0) \
    F(USER_PROFILE_ID, "ID", IPN_T_INT, 0, persist.user_profile.id) \
    F(LOGIN_NAME, "LoginName", IPN_T_STR, 0, persist.user_profile.login_name) \
    F(DISPLAY_NAME, "DisplayName", IPN_T_STR, 0, persist.user_profile.display_name) \
    F(PROFILE_PIC_URL, "ProfilePicURL", IPN_T_STR, IPN_OMITEMPTY, \
      persist.user_profile.profile_pic_url) \
    F(GROUPS, "Groups", IPN_T_RAW, IPN_OMITEMPTY, persist.user_profile.raw_groups) \
    E(USER_PROFILE_END) \
    F(NETWORK_LOCK_KEY, "NetworkLockKey", IPN_T_NLKEY, 0, persist.network_lock_key) \
    F(NODE_ID, "NodeID", IPN_T_STR, 0, persist.node_id) \
    F(ATTESTATION_KEY, "AttestationKey", IPN_T_RAW, IPN_OMITEMPTY, persist.raw_attestation_key) \
    F(DISALLOWED_TKA_STATE_IDS, "DisallowedTKAStateIDs", IPN_T_RAW, IPN_OMITEMPTY, \
      persist.raw_disallowed_tka_state_ids) \
    E(CONFIG_END)

/* IPF_<id>: a schema row's index, for masks and member lookups. */
#define IPF_FIELD_ID(id, name, type, flags, member) IPF_##id,
#define IPF_OBJECT_ID(id, name, flags) IPF_##id,
#define IPF_END_ID(id) IPF_##id,
enum ipn_prefs_id {
    IPN_PREFS_SCHEMA(IPF_FIELD_ID, IPF_OBJECT_ID, IPF_END_ID) IPF_COUNT
};
#undef IPF_FIELD_ID
#undef IPF_OBJECT_ID
#undef IPF_END_ID

/* One id enum per scalar kind, so an accessor given a field of another type does not compile:
 * IPB_<id> names an IPN_T_BOOL row, IPO_<id> an IPN_T_OPTBOOL row and IPS_<id> an IPN_T_STR
 * row, each equal to its IPF_<id>. IPF_KIND_<type>(id, b, o, s) expands b, o or s on the id by the
 * row's kind. */
#define IPF_KIND_IPN_T_BOOL(id, b, o, s) b(id)
#define IPF_KIND_IPN_T_OPTBOOL(id, b, o, s) o(id)
#define IPF_KIND_IPN_T_STR(id, b, o, s) s(id)
#define IPF_KIND_IPN_T_INT(...)
#define IPF_KIND_IPN_T_ADDR(...)
#define IPF_KIND_IPN_T_PRIVKEY(...)
#define IPF_KIND_IPN_T_NLKEY(...)
#define IPF_KIND_IPN_T_PORT(...)
#define IPF_KIND_IPN_T_RAW(...)
#define IPF_KIND_IPN_T_STRLIST(...)
#define IPF_KIND_IPN_T_ENDPOINTLIST(...)
#define IPF_KIND_IPN_T_OBJLIST(...)
#define IPF_KIND_IPN_T_PREFIXLIST(...)
#define IPF_KIND_IPN_T_OBJ(...)
#define IPF_NO_ID(id)
#define IPF_BOOL_ID(id) IPB_##id = IPF_##id,
#define IPF_OPT_ID(id) IPO_##id = IPF_##id,
#define IPF_STR_ID(id) IPS_##id = IPF_##id,
#define IPF_BOOL_ROW(id, name, type, flags, member) \
    IPF_KIND_##type(id, IPF_BOOL_ID, IPF_NO_ID, IPF_NO_ID)
#define IPF_OPT_ROW(id, name, type, flags, member) \
    IPF_KIND_##type(id, IPF_NO_ID, IPF_OPT_ID, IPF_NO_ID)
#define IPF_STR_ROW(id, name, type, flags, member) \
    IPF_KIND_##type(id, IPF_NO_ID, IPF_NO_ID, IPF_STR_ID)
#define IPF_NOT_SCALAR(...)
enum ipn_prefs_bool_id {
    IPN_PREFS_SCHEMA(IPF_BOOL_ROW, IPF_NOT_SCALAR, IPF_NOT_SCALAR)
};
enum ipn_prefs_opt_id {
    IPN_PREFS_SCHEMA(IPF_OPT_ROW, IPF_NOT_SCALAR, IPF_NOT_SCALAR)
};
enum ipn_prefs_str_id {
    IPN_PREFS_SCHEMA(IPF_STR_ROW, IPF_NOT_SCALAR, IPF_NOT_SCALAR)
};
#undef IPF_NO_ID
#undef IPF_BOOL_ID
#undef IPF_OPT_ID
#undef IPF_STR_ID
#undef IPF_BOOL_ROW
#undef IPF_OPT_ROW
#undef IPF_STR_ROW
#undef IPF_NOT_SCALAR

/* One byte per schema row: which fields a MaskedPrefs sets. */
typedef uint8_t ipn_prefs_mask[IPF_COUNT];

/* Zero prefs (new(ipn.MaskedPrefs)) whose routes, null, live in slot. */
void ipn_prefs_clear(struct ipn_prefs *p, enum ipn_routes_slot slot);
/* ipn.NewPrefs(): the defaults a fresh profile and the CLI start from, routes in slot. */
void ipn_prefs_default(struct ipn_prefs *p, enum ipn_routes_slot slot);
/* dst becomes a copy of src whose routes live in slot. */
void ipn_prefs_clone(struct ipn_prefs *dst, const struct ipn_prefs *src, enum ipn_routes_slot slot);
/* A scalar field by its kind's id, for callers that pick the field at run time.
 * set_str returns -1, leaving the field unchanged, when s does not fit. */
int ipn_prefs_get_bool(const struct ipn_prefs *p, enum ipn_prefs_bool_id id);
void ipn_prefs_set_bool(struct ipn_prefs *p, enum ipn_prefs_bool_id id, int value);
enum opt_bool ipn_prefs_get_opt(const struct ipn_prefs *p, enum ipn_prefs_opt_id id);
void ipn_prefs_set_opt(struct ipn_prefs *p, enum ipn_prefs_opt_id id, enum opt_bool value);
const char *ipn_prefs_get_str(const struct ipn_prefs *p, enum ipn_prefs_str_id id);
int ipn_prefs_set_str(struct ipn_prefs *p, enum ipn_prefs_str_id id, const char *s);
/* Selects field id for a MaskedPrefs edit: the whole top-level pref holding it,
 * or only that member inside an IPN_MASKOBJ object such as AutoUpdate. */
void ipn_prefs_mark(uint8_t *mask, enum ipn_prefs_id id);
/* Copies field id from src to dst. */
void ipn_prefs_copy(struct ipn_prefs *dst, const struct ipn_prefs *src, enum ipn_prefs_id id);
/* Whether text field id (a string or a list pref) holds the same value in a and b. */
int ipn_prefs_same_text(const struct ipn_prefs *a, const struct ipn_prefs *b, enum ipn_prefs_id id);

/* The list prefs: AdvertiseRoutes, AdvertiseTags, AdvertiseServices,
 * RelayServerStaticEndpoints and DisallowedTKAStateIDs. Callers read and write them
 * through these functions, never as the JSON the struct stores. */
struct netprefix;
/* Reads the next advertised prefix. Start with a zero cursor. */
int ipn_prefs_next_route(const struct ipn_prefs *p, size_t *cursor, struct netprefix *prefix);
/* Decodes the next string of list pref id into out, NUL-terminated, and returns its length
 * (it may hold NUL bytes), or -1 after the last. Start with a zero cursor. A value that is
 * not a string or does not fit cap is skipped. */
int ipn_prefs_next_string(const struct ipn_prefs *p, enum ipn_prefs_id id, size_t *cursor,
                          char *out, size_t cap);
/* How many values list pref id holds; 0 when it is null or empty. */
size_t ipn_prefs_count(const struct ipn_prefs *p, enum ipn_prefs_id id);
#ifndef UTS_OMIT_TAILNETLOCK
/* A copy of Persist.DisallowedTKAStateIDs. Use the list accessors to read its IDs. */
struct ipn_prefs_tka_ids {
    char json[IPN_TKA_STATE_IDS_JSON];
};
void ipn_prefs_read_tka_ids(const struct ipn_prefs *p, struct ipn_prefs_tka_ids *ids);
/* Restores a previously read list and returns 1 if it changed. */
int ipn_prefs_restore_tka_ids(struct ipn_prefs *p, const struct ipn_prefs_tka_ids *ids);
#endif
/* tsaddr.IsExitRoute: prefix is 0.0.0.0/0 or ::/0. */
int ipn_prefs_is_exit_route(const struct netprefix *prefix);
/* Writes list pref id from strings: start, add each in order, finish. finish stores null
 * for an empty list. It returns -1, and stores null, when the strings do not fit. */
struct ipn_prefs_list {
    struct json_w w;
};
void ipn_prefs_list_start(struct ipn_prefs_list *l, struct ipn_prefs *p, enum ipn_prefs_id id);
void ipn_prefs_list_add(struct ipn_prefs_list *l, const char *s, size_t n);
int ipn_prefs_list_finish(struct ipn_prefs_list *l);
/* Prefs.AdvertisesExitNode: AdvertiseRoutes holds both default routes. */
int ipn_prefs_advertises_exit(const struct ipn_prefs *p);
/* AdvertiseRoutes holds either default route. ipnlocal shrinks each one (Bits() == 0)
 * around the local LANs, so one alone counts, unlike ipn_prefs_advertises_exit. */
int ipn_prefs_advertises_default(const struct ipn_prefs *p);
/* Add or remove both default routes while retaining advertised subnets; a null list stays
 * null on removal, any other becomes an array. Returns 0, or -1 with p unchanged when the
 * routes would pass IPN_MAX_ROUTES or IPN_ROUTES_JSON. */
int ipn_prefs_set_advertise_exit(struct ipn_prefs *p, int enable);
/* Writes p as a JSON object, compact, with its private keys or with them zeroed as LocalAPI
 * does. mask, if not NULL, appends MaskedPrefs' "<Name>Set": true. */
enum ipn_prefs_keys {
    IPN_PREFS_RAW,
    IPN_PREFS_SANITIZED
};
void ipn_prefs_write(struct json_w *w, const struct ipn_prefs *p, enum ipn_prefs_keys keys,
                     const uint8_t *mask);
/* Copies the fields mask selects from src into dst. */
void ipn_prefs_apply(struct ipn_prefs *dst, const struct ipn_prefs *src, const uint8_t *mask);

/* Streams one Prefs (or MaskedPrefs, when mask is not NULL) JSON object out of
 * a larger token stream. Feed it every token from the object's opening brace
 * on, starting from a prefs that already holds the defaults. Unknown fields are
 * ignored; type mismatches and oversized strings fail closed. */
struct ipn_prefs_parser {
    struct ipn_prefs *p;
    uint8_t *mask;
    struct json_w raw;
    int16_t field;
    uint8_t depth, skip, raw_depth, mark, ctx[4];
    uint16_t raw_items;
    uint8_t saved, dropped_oversized;
};
void ipn_prefs_parser_init(struct ipn_prefs_parser *pp, struct ipn_prefs *p, uint8_t *mask);
/* What ipn_prefs_token made of one token. */
enum ipn_prefs_step {
    IPN_PREFS_FAILED = -1, /* stop: the value does not fit its field */
    IPN_PREFS_MORE = 0,    /* feed the next token */
    IPN_PREFS_DONE = 1     /* the object, or a top-level null, is complete */
};
enum ipn_prefs_step ipn_prefs_token(struct ipn_prefs_parser *pp, enum json_tok t, const char *s,
                                    size_t n, int truncated);
/* Parses a whole JSON document holding one Prefs object. Returns 0 or -1. */
int ipn_prefs_parse(struct ipn_prefs *p, uint8_t *mask, const char *json, size_t n);
/* Like ipn_prefs_parse, but returns 1 after discarding an oversized IPN_DROP_OVERSIZED_SAVED
 * field (RelayServerStaticEndpoints). */
int ipn_prefs_parse_saved(struct ipn_prefs *p, const char *json, size_t n);
/* Merge validated prefs objects, retaining unknown members verbatim in stored order. */
size_t ipn_prefs_preserve(char *dst, size_t cap, const char *saved, size_t n, const char *fresh,
                          size_t m);

/* healthmsg.WarnAcceptRoutesOff: status warns when RouteAll is off but peers offer routes. */
#define IPN_WARN_ACCEPT_ROUTES_OFF "Some peers are advertising routes but --accept-routes is false"
#endif

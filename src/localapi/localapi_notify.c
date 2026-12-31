/* ipn.Notify as JSON: the one list of its members, in the reference's order, from which a
 * live notification, an injected one and the injection check are all written. */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/version.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_drive.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_notify.h"
#include "ipn/ipn_policy.h"
#include "localapi/localapi_debug_notify.h"
#include "localapi/localapi_file_progress.h"
#include "localapi/localapi_internal.h"
#include "localapi/localapi_notify_profiles.h"
#include "netmap/netmap.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_watch.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* What a live member writer reads: the notification and the watch it goes to. */
struct notify_view {
    const struct ipn_notify *n;
    const char *session; /* the watch's SessionID, or NULL */
    uint64_t mask;       /* the watch's ipn.NotifyWatchOpt */
    struct localapi_notify_profiles *profiles;
};
/* Writes member name, key included, when the live notification has it. */
typedef void member_writer(struct json_w *w, const char *name, const struct notify_view *v);

static void write_null(struct json_w *w, const char *name, const struct notify_view *v)
{
    (void)v;
    json_key(w, name);
    json_null(w);
}
static void write_text(struct json_w *w, const char *name, const char *text)
{
    json_key(w, name);
    if (text)
        json_str(w, text, strlen(text));
    else
        json_null(w);
}
static void write_session(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (v->session)
        json_key_str(w, name, v->session);
}
static void write_error(struct json_w *w, const char *name, const struct notify_view *v)
{
    write_text(w, name, v->n->err_message);
}
static void write_suspended(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (v->n->suspended)
        json_key_bool(w, name, 1);
}
static void write_login(struct json_w *w, const char *name, const struct notify_view *v)
{
    json_key(w, name);
    if (v->n->login_finished) {
        json_obj(w);
        json_obj_end(w);
    } else
        json_null(w);
}
static void write_state(struct json_w *w, const char *name, const struct notify_view *v)
{
    json_key(w, name);
    if (v->n->state >= 0)
        json_i64(w, v->n->state);
    else
        json_null(w);
}
static void write_prefs(struct json_w *w, const char *name, const struct notify_view *v)
{
    json_key(w, name);
    if (v->n->prefs)
        ipn_prefs_write(w, ipn_current_prefs(), IPN_PREFS_SANITIZED, NULL);
    else
        json_null(w);
}
static void write_self(struct json_w *w, const char *name, const struct notify_view *v)
{
    const struct netmap *m = ipn_netmap();
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    if (!v->n->self_change || !self)
        return;
    if (v->profiles)
        localapi_profiles_self(v->profiles, self->id, self->user,
                               netmap_string(m, self->stable_id));
    json_key(w, name);
    netmap_json_node(w, m, self);
}
static void write_status(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!v->n->initial || !(v->mask & IPN_NOTIFY_INITIAL_STATUS))
        return;
    json_key(w, name);
    localapi_status_write(w, (v->mask & (IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES)) != 0);
}
static void write_peer_updates(struct json_w *w, const char *name, const struct notify_view *v)
{
    (void)name;
    if (v->n->map_update & (NETMAP_WATCH_FULL | NETMAP_WATCH_PEERS) &&
        v->mask & (IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES))
        netmap_watch_write_peers(w, ipn_netmap(), (v->mask & IPN_NOTIFY_PATCHES) != 0);
}
struct native_profile {
    const struct netmap *map;
    const struct nm_user *user;
};
static void write_native_profile(struct json_w *w, const void *ctx)
{
    const struct native_profile *p = ctx;
    netmap_json_user(w, p->map, p->user);
}
static void write_user_updates(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!(v->n->map_update & (NETMAP_WATCH_FULL | NETMAP_WATCH_USERS)) ||
        !(v->mask & (IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES)))
        return;
    const struct netmap *m = ipn_netmap();
    int opened = 0;
    for (const struct nm_user *u = netmap_watch_next_user(m, NULL); u;
         u = netmap_watch_next_user(m, u)) {
        const struct native_profile profile = {m, u};
        if (!localapi_profiles_changed(v->profiles, u->id, write_native_profile, &profile))
            continue;
        if (!opened) {
            json_key(w, name);
            json_obj(w);
            opened = 1;
        }
        char id[24];
        fmt(id, sizeof id, "%lld", (long long)u->id);
        json_key(w, id);
        write_native_profile(w, &profile);
    }
    if (opened)
        json_obj_end(w);
}
static void write_peer_state(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!(v->mask & IPN_NOTIFY_WIREGUARD))
        return;
    if (v->n->initial)
        engine_write_peer_sessions(w);
    if (v->n->session_peer) {
        json_key(w, name);
        json_obj(w);
        engine_write_peer_session(w, v->n->session_peer, v->n->session_state, v->n->session_at);
        json_obj_end(w);
    }
}
static void write_engine(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!v->n->engine) {
        write_null(w, name, v);
        return;
    }
    json_key(w, name);
    engine_ipn_status(w);
}
static void write_browse(struct json_w *w, const char *name, const struct notify_view *v)
{
    write_text(w, name, v->n->browse_to_url);
}
static void write_waiting(struct json_w *w, const char *name, const struct notify_view *v)
{
    (void)localapi_file_notify_waiting(w, name, v->n);
}
static void write_incoming(struct json_w *w, const char *name, const struct notify_view *v)
{
    localapi_file_notify_incoming(w, name, v->n);
}
static void write_outgoing(struct json_w *w, const char *name, const struct notify_view *v)
{
    localapi_file_notify_outgoing(w, name, v->n);
}
static void write_health(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!v->n->health && !(v->n->initial && v->mask & IPN_NOTIFY_INITIAL_HEALTH))
        return;
    json_key(w, name);
    ipn_health_snapshot_json(w, ipn_netmap(), (v->mask & IPN_NOTIFY_HEALTH_ACTIONS) != 0);
}
static void write_exit(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (v->n->suggested_exit)
        json_key_str(w, name, v->n->suggested_exit);
}
static void write_drive(struct json_w *w, const char *name, const struct notify_view *v)
{
    const char *shares = ipn_drive_notify_value(v->n, (v->mask & IPN_NOTIFY_INITIAL_DRIVE) != 0);
    if (!shares) {
        write_null(w, name, v);
        return;
    }
    json_key(w, name);
    json_raw(w, shares, strlen(shares));
}
static void write_policy(struct json_w *w, const char *name, const struct notify_view *v)
{
    if (!UTS_HAS_SYSPOLICY || !v->n->initial || !(v->mask & IPN_NOTIFY_POLICY))
        return;
    json_key(w, name);
    ipn_policy_write(w, "Device");
}

/* ipn.Notify's members after Version, in the reference's order. */
#define NOTIFY_MEMBERS(M) \
    M("SessionID", write_session, 0, 0, 's') \
    M("ErrMessage", write_error, 0, 1, 's') \
    M("Suspended", write_suspended, 0, 0, 'b') \
    M("LoginFinished", write_login, 0, 1, 'm') \
    M("State", write_state, 0, 1, 'i') \
    M("Prefs", write_prefs, 0, 1, 'p') \
    M("SelfChange", write_self, 0, 0, '{') \
    M("InitialStatus", write_status, 0, 0, '{') \
    M("PeerChangedPatch", write_peer_updates, IPN_NOTIFY_PATCHES, 0, '[') \
    M("PeersChanged", NULL, IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES, 0, '[') \
    M("PeersRemoved", NULL, IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES, 0, '[') \
    M("UserProfiles", write_user_updates, IPN_NOTIFY_PEERS | IPN_NOTIFY_PATCHES, 0, '{') \
    M("PeerState", write_peer_state, IPN_NOTIFY_WIREGUARD, 0, '{') \
    M("Engine", write_engine, 0, 1, '{') \
    M("BrowseToURL", write_browse, 0, 1, 's') \
    M("FilesWaiting", UTS_HAS_TAILDROP ? write_waiting : NULL, 0, 0, 'm') \
    M("IncomingFiles", UTS_HAS_TAILDROP ? write_incoming : NULL, 0, 0, '[') \
    M("OutgoingFiles", UTS_HAS_TAILDROP ? write_outgoing : NULL, 0, 0, '[') \
    M("LocalTCPPort", NULL, 0, 0, 'u') \
    M("ClientVersion", NULL, 0, 0, '{') \
    M("DriveShares", UTS_HAS_DRIVE ? write_drive : write_null, 0, 1, '[') \
    M("Health", write_health, 0, 0, '{') \
    M("SuggestedExitNode", write_exit, 0, 0, 's') \
    M("Policy", write_policy, 0, 0, '{')

static const struct notify_member {
    const char *name;
    member_writer *live; /* NULL: a live notification never has it */
} members[] = {
#define LIVE_MEMBER(name, live, mask, required, kind) {name, live},
    NOTIFY_MEMBERS(LIVE_MEMBER)
#undef LIVE_MEMBER
};
enum {
    MEMBER_COUNT = sizeof members / sizeof members[0]
};

void localapi_notify_write(struct json_w *w, const struct ipn_notify *n, const char *session,
                           uint64_t mask, struct localapi_notify_profiles *profiles)
{
    const struct notify_view v = {n, session, mask, profiles};
    json_obj(w);
    json_key_str(w, "Version", TS_VERSION_LONG);
    for (size_t i = 0; i < MEMBER_COUNT; i++)
        if (members[i].live)
            members[i].live(w, members[i].name, &v);
    json_obj_end(w);
}

#ifndef UTS_OMIT_DEBUG
static const struct {
    uint32_t mask;
    uint8_t required, kind;
} injected[] = {
#define INJECTED_MEMBER(name, live, mask, required, kind) {mask, required, kind},
    NOTIFY_MEMBERS(INJECTED_MEMBER)
#undef INJECTED_MEMBER
};

/* PeersChanged-only subscribers receive full current nodes in place of patches. */
static void promoted_peers(struct json_w *w, const char *name, const char *body, size_t body_len)
{
    size_t len, cursor = 0, item_len;
    const char *v = json_value_member(body, body_len, name, &len);
    int opened = v && *v == '[';
    if (opened) {
        json_key(w, name);
        json_arr(w);
        const char *item;
        while ((item = json_value_item(v, len, &cursor, &item_len)))
            localapi_debug_notify_value(w, "SelfChange", item, item_len, 0);
    }
    v = json_value_member(body, body_len, "PeerChangedPatch", &len);
    const struct netmap *m = ipn_netmap();
    cursor = 0;
    const char *item;
    while (m && v && (item = json_value_item(v, len, &cursor, &item_len))) {
        size_t id_len;
        const char *id_text = json_value_member(item, item_len, "NodeID", &id_len);
        int64_t id;
        if (!id_text || json_parse_i64(id_text, id_len, &id))
            continue;
        const struct nm_node *node = localapi_node_by_id(m, id);
        if (!node)
            continue;
        if (!opened) {
            opened = 1;
            json_key(w, name);
            json_arr(w);
        }
        netmap_json_node(w, m, node);
    }
    if (opened)
        json_arr_end(w);
}

struct injected_view {
    const char *body;
    size_t len;
    uint64_t mask;
    struct localapi_notify_profiles *profiles;
    const struct ipn_notify *files; /* FilesWaiting when the body leaves it out */
};
struct json_profile {
    const char *json;
    size_t len;
};
static void write_json_profile(struct json_w *w, const void *ctx)
{
    const struct json_profile *p = ctx;
    localapi_debug_notify_value(w, "UserProfile", p->json, p->len, 0);
}
static void injected_profiles(struct json_w *w, const char *body, size_t len,
                              struct localapi_notify_profiles *profiles)
{
    char key[JSON_KEY_MAX];
    const char *after = NULL, *value;
    size_t size;
    int opened = 0;
    while ((value = json_value_next_key(body, len, after, key, sizeof key, &size))) {
        int64_t id;
        after = key;
        if (json_parse_i64(key, strlen(key), &id))
            continue;
        const struct json_profile profile = {value, size};
        if (json_value_is_null(value, size) ||
            !localapi_profiles_changed(profiles, id, write_json_profile, &profile))
            continue;
        if (!opened) {
            json_key(w, "UserProfiles");
            json_obj(w);
            opened = 1;
        }
        json_key(w, key);
        write_json_profile(w, &profile);
    }
    if (opened)
        json_obj_end(w);
    else if (!after) {
        json_key(w, "UserProfiles");
        json_obj(w);
        json_obj_end(w);
    }
}
static void injected_self(const struct injected_view *v, const char *body, size_t len)
{
    char stable_id[64];
    int64_t id = 0, user = 0;
    size_t field_len;
    const char *field = json_value_member(body, len, "ID", &field_len);
    if (field)
        (void)json_parse_i64(field, field_len, &id);
    field = json_value_member(body, len, "User", &field_len);
    if (field)
        (void)json_parse_i64(field, field_len, &user);
    field = json_value_member(body, len, "StableID", &field_len);
    stable_id[0] = 0;
    if (field)
        (void)json_value_string(field, field_len, stable_id, sizeof stable_id);
    localapi_profiles_self(v->profiles, id, user, stable_id);
}
static void injected_member(struct json_w *w, const struct injected_view *view, size_t index)
{
    const char *body = view->body;
    size_t body_len = view->len;
    uint64_t mask = view->mask;
    const char *name = members[index].name;
    if ((mask & IPN_NOTIFY_PEERS) && !(mask & IPN_NOTIFY_PATCHES) &&
        !strcmp(name, "PeersChanged")) {
        promoted_peers(w, name, body, body_len);
        return;
    }
    size_t len = 0, cursor = 0, item_len;
    const char *v = json_value_member(body, body_len, name, &len);
    int zero = !v || json_value_is_null(v, len);
    if (zero && UTS_HAS_TAILDROP && !strcmp(name, "FilesWaiting") &&
        localapi_file_notify_waiting(w, name, view->files))
        return;
    if (!injected[index].required &&
        (zero || IS_LIT(v, len, "false") || (IS_LIT(v, len, "\"\"") && !strcmp(name, "SessionID"))))
        return;
    if (injected[index].mask && !(injected[index].mask & mask) &&
        json_value_item(v, len, &cursor, &item_len))
        return;
    if (!zero && view->profiles) {
        if (!strcmp(name, "SelfChange"))
            injected_self(view, v, len);
        if (!strcmp(name, "UserProfiles")) {
            injected_profiles(w, v, len, view->profiles);
            return;
        }
    }
    json_key(w, name);
    if (zero)
        json_null(w);
    else if (injected[index].kind == 'm') {
        json_obj(w);
        json_obj_end(w);
    } else if (injected[index].kind == 'p') {
        struct ipn_prefs prefs;
        ipn_prefs_clear(&prefs, IPN_ROUTES_INPUT);
        uint8_t given[IPF_COUNT] = {0};
        if (ipn_prefs_parse(&prefs, given, v, len))
            json_null(w);
        else
            ipn_prefs_write(w, &prefs, IPN_PREFS_SANITIZED, NULL);
    } else
        localapi_debug_notify_value(w, name, v, len, mask);
}

void localapi_notify_write_injected(struct json_w *w, const char *body, size_t len, uint64_t mask,
                                    struct localapi_notify_profiles *profiles)
{
    struct ipn_notify scratch;
    const struct injected_view view = {
        body, len, mask, profiles,
        localapi_file_notify_prepare(&(struct ipn_notify){.state = -1}, &scratch)};
    size_t version_len;
    const char *version = json_value_member(body, len, "Version", &version_len);
    json_obj(w);
    json_key(w, "Version");
    if (version && *version == '"' && version_len > 2)
        localapi_debug_notify_value(w, "Version", version, version_len, mask);
    else
        json_str(w, TS_VERSION_LONG, sizeof TS_VERSION_LONG - 1);
    for (size_t i = 0; i < MEMBER_COUNT; i++)
        injected_member(w, &view, i);
    json_obj_end(w);
}

static int field_valid(const char *v, size_t n, char kind)
{
    int64_t number;
    switch (kind) {
    case 's':
        return *v == '"';
    case 'b':
        return *v == 'f' || *v == 't';
    case 'i':
        return !json_parse_i64(v, n, &number);
    case 'u':
        return !json_parse_i64(v, n, &number) && number >= 0 && number <= UINT16_MAX;
    case 'm':
    case 'p':
        return *v == '{';
    default:
        return *v == kind;
    }
}

int localapi_notify_injectable(const char *body, size_t len)
{
    size_t version_len;
    const char *version = json_value_member(body, len, "Version", &version_len);
    if (version && *version != '"' && !json_value_is_null(version, version_len))
        return 0;
    for (size_t i = 0; i < MEMBER_COUNT; i++) {
        size_t n;
        const char *v = json_value_member(body, len, members[i].name, &n);
        if (v && !json_value_is_null(v, n) && !field_valid(v, n, (char)injected[i].kind))
            return 0;
    }
    struct json_w w;
    struct json_window window = {0};
    json_w_window(&w, &window);
    localapi_notify_write_injected(&w, body, len, UINT64_MAX, NULL);
    return !w.overflow;
}
#endif
#undef NOTIFY_MEMBERS

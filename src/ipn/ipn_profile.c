/* Profiles, as ipnlocal's profileManager: the _profiles index of every
 * login and _current-profile, both in the state file. */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "base/random.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_profile_data.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

static char ipn_profile_index[IPN_PROFILE_STATE_MAX];

void ipn_profile_metrics(void)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    size_t len, count = 0, cursor = 0, item;
    const char *profiles = ipn_store_get(IPN_KEY_PROFILES, &len);
    while (profiles && json_value_item(profiles, len, &cursor, &item))
        count++;
    metric_gauge(PROFILES_COUNT, count);
}

const char *ipn_profile_id(const char *key)
{
    size_t prefix = sizeof IPN_PROFILE_KEY_PREFIX - 1;
    return key && !strncmp(key, IPN_PROFILE_KEY_PREFIX, prefix) ? key + prefix : "";
}

enum profile_object {
    PROFILE_OBJECT,
    PROFILE_NETWORK,
    PROFILE_USER
};

/* Refresh known fields while retaining future fields, including nested ones. */
static void profile_object(struct json_w *w, struct ipn_profile fresh, struct ipn_profile old,
                           enum profile_object kind)
{
    size_t cursor = 0, n;
    const char *value;
    char name[256];
    json_obj(w);
    while ((value = json_value_next(fresh.json, fresh.len, &cursor, name, sizeof name, &n))) {
        json_key(w, name);
        size_t len;
        const char *prior = old.json ? json_value_member(old.json, old.len, name, &len) : NULL;
        if (kind == PROFILE_OBJECT && prior && *prior == '{' &&
            (!strcmp(name, "UserProfile") || !strcmp(name, "NetworkProfile")))
            profile_object(w, (struct ipn_profile){value, n}, (struct ipn_profile){prior, len},
                           !strcmp(name, "UserProfile") ? PROFILE_USER : PROFILE_NETWORK);
        else
            json_raw(w, value, n);
    }
    cursor = 0;
    while (old.json &&
           (value = json_value_next(old.json, old.len, &cursor, name, sizeof name, &n))) {
        size_t len;
        if (json_value_member(fresh.json, fresh.len, name, &len) ||
            (kind == PROFILE_OBJECT && !strcmp(name, "Created")) ||
            (kind == PROFILE_USER && !strcmp(name, "ProfilePicURL")))
            continue;
        json_key(w, name);
        json_raw(w, value, n);
    }
    json_obj_end(w);
}

/* _profiles holds every profile as compact JSON; drop or add one entry. */
static size_t encode_profiles(const char *id, const char *entry)
{
    size_t n, cursor = 0, len;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len), *v;
    char other[64];
    struct json_w w;
    json_w_init(&w, ipn_profile_index, sizeof ipn_profile_index);
    json_obj(&w);
    while (raw && (v = json_value_next(raw, len, &cursor, other, sizeof other, &n))) {
        int order = strcmp(id, other);
        if (entry && order < 0) {
            json_key(&w, id);
            json_raw(&w, entry, strlen(entry));
            entry = NULL;
        }
        if (!order) {
            if (entry) {
                json_key(&w, id);
                profile_object(&w, (struct ipn_profile){entry, strlen(entry)},
                               (struct ipn_profile){v, n}, PROFILE_OBJECT);
                entry = NULL;
            }
            continue;
        }
        json_key(&w, other);
        json_raw(&w, v, n);
    }
    if (entry) {
        json_key(&w, id);
        json_raw(&w, entry, strlen(entry));
    }
    json_obj_end(&w);
    return w.overflow ? (size_t)-1 : w.len;
}

/* Reuse the oldest login for this control/user or node; discard duplicates. */
static void profile_identity(char key[IPN_PROFILE_KEY_MAX], char created[40],
                             const struct ipn_prefs *p)
{
    struct ipn_profile profile = {0};
    char selected[IPN_PROFILE_KEY_MAX] = "";
    while ((profile = ipn_profile_next(profile)).json) {
        char other[256], node[64], profile_key[IPN_PROFILE_KEY_MAX];
        size_t n, len;
        const char *v = json_value_member(profile.json, profile.len, "ControlURL", &n);
        if (!v || json_value_string(v, n, other, sizeof other) ||
            strcmp(other, p->control_url) != 0)
            continue;
        v = json_value_member(profile.json, profile.len, "NodeID", &n);
        if (!v || json_value_string(v, n, node, sizeof node))
            continue;
        v = json_value_member(profile.json, profile.len, "UserProfile", &n);
        v = json_value_member(v, n, "ID", &len);
        int64_t user;
        if (!v || json_parse_i64(v, len, &user) ||
            (user != p->persist.user_profile.id && strcmp(node, p->persist.node_id) != 0))
            continue;
        if (ipn_profile_key(profile, profile_key))
            continue;
        if (!strcmp(profile_key, selected))
            continue;
        if (*selected) {
            if (ipn_profile_delete(profile_key))
                return;
            profile = (struct ipn_profile){0};
            continue;
        }
        fmt_copy(selected, sizeof selected, profile_key);
        v = json_value_member(profile.json, profile.len, "Created", &n);
        if (!v || json_value_string(v, n, created, 40))
            created[0] = 0;
    }
    if (*selected)
        memcpy(key, selected, sizeof selected);
}

static int write_profile(const char *key, const char *entry, const struct ipn_prefs *p)
{
    size_t len = encode_profiles(ipn_profile_id(key), entry);
    if (len == (size_t)-1)
        return -1;
    struct ipn_store_write writes[3] = {
        {IPN_KEY_PROFILES, ipn_profile_index, len},
        {IPN_KEY_CURRENT_PROFILE, key, strlen(key)},
    };
    if (!p)
        return ipn_store_put_batch(writes, 2);
    writes[2].key = key;
    writes[2].value = ipn_encode_prefs(key, p, &writes[2].len);
    return writes[2].value ? ipn_store_put_batch(writes, 3) : -1;
}

void ipn_profile_create(char key[IPN_PROFILE_KEY_MAX], const struct ipn_prefs *p,
                        const struct netmap *m)
{
    const char *login = p->persist.user_profile.login_name;
    uint8_t r[2];
    char id[5], entry[2048], created[40], selected[IPN_PROFILE_KEY_MAX];
    memcpy(selected, key, sizeof selected);
    struct timespec now;
    if (!*selected) {
        do {
            random_bytes(r, sizeof r);
            hex_encode(id, r, 2);
        } while (ipn_profile_get(id).json);
        fmt(selected, sizeof selected, IPN_PROFILE_KEY_PREFIX "%s", id);
    }
    now = loop_wall_clock();
    fmt_time(created, sizeof created, (int64_t)now.tv_sec, (uint32_t)now.tv_nsec, 0);
    profile_identity(selected, created, p);
    fmt_copy(id, sizeof id, ipn_profile_id(selected));
    struct json_w w;
    json_w_init(&w, entry, sizeof entry - 1);
    json_obj(&w);

    json_key_str(&w, "ID", id);
    json_key_str(&w, "Name", *p->profile_name ? p->profile_name : login);
    json_key(&w, "NetworkProfile");
    json_obj(&w);
    char suffix[256];
    netmap_magic_dns_suffix(m, suffix, sizeof suffix);
    json_key_str(&w, "MagicDNSName", suffix);
    json_key_str(&w, "DomainName", m ? netmap_string(m, netmap_state(m)->domain) : "");
    char display[256] = "";
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    size_t len, cursor = 0, n;
    const char *values = netmap_node_cap(m, self, "tailnet-display-name", &len);
    const char *first = values ? json_value_item(values, len, &cursor, &n) : NULL;
    if (first && json_value_string(first, n, display, sizeof display))
        display[0] = 0;
    json_key_str(&w, "DisplayName", display);
    json_obj_end(&w);
    json_key_str(&w, "Key", selected);
    json_key(&w, "UserProfile");
    json_obj(&w);
    json_key_i64(&w, "ID", p->persist.user_profile.id);
    json_key_str(&w, "LoginName", login);
    json_key_str(&w, "DisplayName",
                 *p->persist.user_profile.display_name ? p->persist.user_profile.display_name
                                                       : login);
    if (*p->persist.user_profile.profile_pic_url)
        json_key_str(&w, "ProfilePicURL", p->persist.user_profile.profile_pic_url);
    json_obj_end(&w);
    json_key_str(&w, "NodeID", p->persist.node_id);
    json_key_str(&w, "LocalUserID", "");
    json_key_str(&w, "ControlURL", p->control_url);
    if (*created)
        json_key_str(&w, "Created", created);
    json_obj_end(&w);
    if (w.overflow)
        return;
    entry[w.len] = 0;
    const struct ipn_prefs *document =
        strcmp(key, selected) != 0 || !ipn_store_get(selected, NULL) ? p : NULL;
    if (!write_profile(selected, entry, document)) {
        memcpy(key, selected, sizeof selected);
        ipn_profile_metrics();
    }
}

int ipn_profile_delete(const char *key)
{
    if (ipn_store_put(key, NULL, 0))
        return -1;
    size_t len = encode_profiles(ipn_profile_id(key), NULL);
    if (len == (size_t)-1 || ipn_store_put(IPN_KEY_PROFILES, ipn_profile_index, len))
        return -1;
    ipn_cache_delete(ipn_profile_id(key));
    ipn_profile_data_delete(ipn_profile_id(key));
    metric_inc(PROFILES_DELETE);
    ipn_profile_metrics();
    return 0;
}

void ipn_profile_rename(const char *key, const struct ipn_prefs *p)
{
    size_t len, cursor = 0, n;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len), *profile;
    char id[64];
    while (raw && (profile = json_value_next(raw, len, &cursor, id, sizeof id, &n))) {
        if (strcmp(id, ipn_profile_id(key)) != 0)
            continue;
        size_t old_len;
        const char *old = json_value_member(profile, n, "Name", &old_len);
        if (!old)
            return;
        const char *name = *p->profile_name ? p->profile_name : p->persist.user_profile.login_name;
        char encoded[768];
        struct json_w w;
        json_w_init(&w, encoded, sizeof encoded);
        json_str(&w, name, strlen(name));
        size_t prefix = (size_t)(old - raw), suffix = len - prefix - old_len;
        if (w.overflow || prefix + w.len + suffix > sizeof ipn_profile_index)
            return;
        memcpy(ipn_profile_index, raw, prefix);
        memcpy(ipn_profile_index + prefix, encoded, w.len);
        memcpy(ipn_profile_index + prefix + w.len, old + old_len, suffix);
        (void)ipn_store_put(IPN_KEY_PROFILES, ipn_profile_index, prefix + w.len + suffix);
        return;
    }
}

int ipn_profile_name_taken(const char *name, const char *profile_id)
{
    size_t len, cursor = 0, n;
    const char *raw = ipn_store_get(IPN_KEY_PROFILES, &len), *profile;
    char id[64], other[128];
    while (raw && (profile = json_value_next(raw, len, &cursor, id, sizeof id, &n))) {
        size_t size;
        const char *v = json_value_member(profile, n, "Name", &size);
        if (v && !json_value_string(v, size, other, sizeof other) && !strcmp(name, other) &&
            strcmp(profile_id, id) != 0)
            return 1;
    }
    return 0;
}

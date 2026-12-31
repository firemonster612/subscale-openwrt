/* Linux JSON policy validation and immutable device-scope snapshots.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_policy.h"
#include "base/flag_duration.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "control/control.h"
#include "ipn/ipn_config_internal.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include <stdint.h>
#include <string.h>

enum {
    STRING,
    BOOL,
    PREF,
    VISIBILITY,
    DURATION,
    LIST
};
static const struct policy_key {
    const char *name;
    uint8_t type;
} policy_keys[] = {
#define POLICY_KEY_ROW(id, name, type) [IPN_POLICY_##id] = {name, type},
    IPN_POLICY_KEYS(POLICY_KEY_ROW)
#undef POLICY_KEY_ROW
};

/* A string setting with its NUL; the longest is an AuthKey. A longer one fails the load. */
enum {
    POLICY_STRING_MAX = CONTROL_AUTHKEY_MAX,
    POLICY_DURATION_MAX = 128
};
static char ipn_policy_json[8192];
static size_t ipn_policy_len;
static int ipn_policy_loaded, ipn_policy_debug;

void ipn_policy_set_debug_logging(int enabled)
{
    ipn_policy_debug = enabled;
}

static const struct policy_key *find_key(const char *key)
{
    for (size_t i = 0; i < sizeof policy_keys / sizeof policy_keys[0]; i++)
        if (!strcmp(policy_keys[i].name, key))
            return &policy_keys[i];
    return NULL;
}

static int write_value(struct json_w *w, unsigned type, const char *v, size_t n)
{
    char text[POLICY_STRING_MAX];
    if (type == BOOL) {
        if (!((n == 4 && !memcmp(v, LIT("true"))) || (n == 5 && !memcmp(v, LIT("false")))))
            return -1;
        json_raw(w, v, n);
        return 0;
    }
    if (type == LIST) {
        if (*v != '[')
            return -1;
        size_t cursor = 0, len;
        const char *item;
        json_arr(w);
        while ((item = json_value_item(v, n, &cursor, &len))) {
            if (json_value_string(item, len, text, sizeof text))
                return -1;
            json_str_plain(w, text, strlen(text));
        }
        json_arr_end(w);
        return 0;
    }
    size_t len;
    if (json_value_string_n(v, n, text, sizeof text, &len))
        return -1;
    if (type == PREF && strcmp(text, "always") != 0 && strcmp(text, "never") != 0 &&
        strcmp(text, "user-decides") != 0)
        return -1;
    if (type == VISIBILITY && strcmp(text, "show") != 0 && strcmp(text, "hide") != 0)
        return -1;
    if (type == DURATION) {
        char value[FMT_DURATION_MAX];
        int64_t ns;
        if (flag_duration_parse(text, &ns))
            return -1;
        if (len >= POLICY_DURATION_MAX) {
            w->overflow = 1;
            return 0;
        }
        json_str(w, value, fmt_duration(value, sizeof value, ns));
    } else
        json_str_plain(w, text, strlen(text));
    return 0;
}

void ipn_policy_load(const char *path)
{
    ipn_policy_len = 0;
    ipn_policy_loaded = 0;
    if (!path || !*path)
        return;
    size_t n;
    const char *text = ipn_config_read(path, &n);
    if (!text)
        return;
    size_t cursor = 0, len;
    char key[128];
    const char *v;
    struct json_w w;
    json_w_init(&w, ipn_policy_json, sizeof ipn_policy_json);
    json_obj(&w);
    while ((v = json_value_next(text, n, &cursor, key, sizeof key, &len))) {
        const struct policy_key *def = find_key(key);
        json_key(&w, key);
        if (!def || write_value(&w, def->type, v, len)) {
            log_printf("syspolicy: invalid %s: policy setting %s", path, key);
            return;
        }
    }
    json_obj_end(&w);
    if (w.overflow)
        return;
    ipn_policy_len = w.len;
    ipn_policy_loaded = 1;
}

static void setting_text(char out[POLICY_STRING_MAX], const char *v, size_t len)
{
    if (*v == '"') {
        (void)json_value_string(v, len, out, POLICY_STRING_MAX);
        return;
    }
    if (*v != '[') {
        fmt(out, POLICY_STRING_MAX, "%.*s", (int)len, v);
        return;
    }
    size_t cursor = 0, item_len, used = 1;
    const char *item;
    out[0] = '[';
    while ((item = json_value_item(v, len, &cursor, &item_len))) {
        char text[POLICY_STRING_MAX];
        if (json_value_string(item, item_len, text, sizeof text))
            break;
        size_t added = fmt(out + used, POLICY_STRING_MAX - used, "%s%s", used > 1 ? " " : "", text);
        if (added >= POLICY_STRING_MAX - used)
            break;
        used += added;
    }
    fmt_copy(out + used, POLICY_STRING_MAX - used, "]");
}

void ipn_policy_reload(void)
{
    if (!ipn_policy_debug)
        return;
    /* The reference's JSONPolicyStore re-reads its in-memory values on Reload. */
    size_t cursor = 0, len;
    char name[128];
    const char *v;
    while (
        (v = json_value_next(ipn_policy_json, ipn_policy_len, &cursor, name, sizeof name, &len))) {
        char value[POLICY_STRING_MAX] = "";
        setting_text(value, v, len);
        log_printf("syspolicy: JSONFile (Device)(\"%s\") = %s", name, value);
    }
}

int ipn_policy_bool(enum ipn_policy_key key)
{
    size_t n;
    const char *v = json_value_member(ipn_policy_json, ipn_policy_len, policy_keys[key].name, &n);
    return v && n == 4 && !memcmp(v, LIT("true"));
}

const char *ipn_policy_string(enum ipn_policy_key key, char *out, size_t cap)
{
    size_t n;
    const char *v = json_value_member(ipn_policy_json, ipn_policy_len, policy_keys[key].name, &n);
    return v && !json_value_string(v, n, out, cap) ? out : NULL;
}

int ipn_policy_exit_allowed(const char *id)
{
    size_t n, len, cursor = 0;
    const char *list =
        json_value_member(ipn_policy_json, ipn_policy_len,
                          policy_keys[IPN_POLICY_ALLOWED_SUGGESTED_EXIT_NODES].name, &n);
    if (!list)
        return 1;
    const char *item;
    while ((item = json_value_item(list, n, &cursor, &len))) {
        char value[128];
        if (!json_value_string(item, len, value, sizeof value) && !strcmp(value, id))
            return 1;
    }
    return 0;
}

static void origin(struct json_w *w)
{
    json_obj(w);
    json_key_str(w, "Name", "JSONFile");
    json_key_str(w, "Scope", "Device");
    json_obj_end(w);
}

void ipn_policy_write(struct json_w *w, const char *scope)
{
    json_obj(w);
    json_key(w, "Summary");
    json_obj(w);
    json_key_str(w, "Scope", scope);
    if (ipn_policy_loaded) {
        json_key(w, "Origin");
        origin(w);
    }
    json_obj_end(w);
    int opened = 0;
    for (size_t i = 0; i < sizeof policy_keys / sizeof policy_keys[0]; i++) {
        const struct policy_key *key = &policy_keys[i];
        size_t n;
        const char *v = json_value_member(ipn_policy_json, ipn_policy_len, key->name, &n);
        if (!v)
            continue;
        if (!opened++) {
            json_key(w, "Settings");
            json_obj(w);
        }
        json_key(w, key->name);
        json_obj(w);
        json_key(w, "Value");
        json_raw(w, v, n);
        json_key(w, "Origin");
        origin(w);
        json_obj_end(w);
    }
    if (opened)
        json_obj_end(w);
    json_obj_end(w);
}

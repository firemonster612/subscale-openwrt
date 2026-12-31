/* Load alpha0 declarative prefs through the shared MaskedPrefs codec.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "ipn/ipn_config.h"
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/netaddr.h"
#include "control/control.h"
#include "crypto/crypto.h"
#include "ipn/ipn.h"
#include "ipn/ipn_config_internal.h"
#include "ipn/ipn_internal.h"
#include "magic/magicsock.h"
#include "prefs/ipn_prefs.h"
#include "prefs/netfilter_mode.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "serveconfig/serve_config.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

static const char *ipn_config_path;
static int ipn_config_lock;
static char ipn_config_auth[CONTROL_AUTHKEY_MAX];

struct config_field {
    const char *name, *pref, *on_null;
};
static const struct config_field config_fields[] = {
    {"ServerURL", "ControlURL", NULL},
    {"Enabled", "WantRunning", "true"},
    {"OperatorUser", "OperatorUser", NULL},
    {"Hostname", "Hostname", NULL},
    {"AcceptDNS", "CorpDNS", "false"},
    {"AcceptRoutes", "RouteAll", "false"},
    {"AllowLANWhileUsingExitNode", "ExitNodeAllowLANAccess", "false"},
    {"AdvertiseRoutes", "AdvertiseRoutes", NULL},
    {"DisableSNAT", "NoSNAT", "false"},
    {"NoStatefulFiltering", "NoStatefulFiltering", "null"},
    {"AdvertiseServices", "AdvertiseServices", "null"},
    {"AppConnector", "AppConnector", NULL},
    {"PostureChecking", "PostureChecking", "false"},
    {"RunSSHServer", "RunSSH", "false"},
    {"RunWebClient", "RunWebClient", "false"},
    {"ShieldsUp", "ShieldsUp", "false"},
    {"RemoteConfig", "RemoteConfig", "false"},
    {"AutoUpdate", "AutoUpdate", NULL},
    {"RelayServerPort", "RelayServerPort", "null"},
    {"RelayServerStaticEndpoints", "RelayServerStaticEndpoints", "null"},
};

static const struct config_field *find_field(const char *name)
{
    for (size_t i = 0; i < sizeof config_fields / sizeof config_fields[0]; i++)
        if (!strcasecmp(config_fields[i].name, name))
            return &config_fields[i];
    return NULL;
}

static void set_value(struct json_w *w, const char *key, const char *v, size_t n)
{
    json_key(w, key);
    if (v)
        json_raw(w, v, n);
    else
        json_null(w);
    char mark[96];
    fmt(mark, sizeof mark, "%sSet", key);
    json_key(w, mark);
    if (!strcmp(key, "AutoUpdate"))
        json_raw(w, "{\"CheckSet\":true,\"ApplySet\":true}", 33);
    else
        json_bool(w, 1);
}

/* NULL from the iterator also means a key exceeded its output bound. */
static int object_end(const char *text, size_t len, size_t cursor)
{
    if (!cursor) {
        while (cursor < len && strchr(" \t\r\n", text[cursor]))
            cursor++;
        if (cursor < len && text[cursor] == '{')
            cursor++;
    }
    while (cursor < len && strchr(" \t\r\n", text[cursor]))
        cursor++;
    return cursor < len && text[cursor] == '}';
}

static int config_object_valid(const char *text, size_t len, const char *pref)
{
    if (!strcmp(pref, "AppConnector") || !strcmp(pref, "AutoUpdate")) {
        char key[16];
        size_t cursor = 0, n;
        while (json_value_next(text, len, &cursor, key, sizeof key, &n)) {
            if (!strcmp(pref, "AppConnector")) {
                if (strcasecmp(key, "advertise") != 0)
                    return 0;
            } else if (strcasecmp(key, "check") != 0 && strcasecmp(key, "apply") != 0)
                return 0;
        }
        return object_end(text, len, cursor);
    }
    return 1;
}

static const char *translate(struct json_w *w, const char *key, const char *v, size_t n)
{
    const struct config_field *field = find_field(key);
    if (field) {
        if (json_value_is_null(v, n)) {
            if (!field->on_null)
                return NULL;
            v = field->on_null;
            n = strlen(v);
        }
        if (!config_object_valid(v, n, field->pref))
            return "unknown config field";
        set_value(w, field->pref, v, n);
        return NULL;
    }
    if (!strcasecmp(key, "version") || !strcasecmp(key, "locked") || !strcasecmp(key, "authKey"))
        return NULL;
    char text[256];
    if (!strcasecmp(key, "exitNode")) {
        if (json_value_is_null(v, n))
            return NULL;
        if (json_value_string(v, n, text, sizeof text))
            return "invalid exitNode";
        struct netaddr addr;
        set_value(w, netaddr_parse(&addr, text) ? "ExitNodeID" : "ExitNodeIP", v, n);
        return NULL;
    }
    if (!strcasecmp(key, "netfilterMode")) {
        if (json_value_is_null(v, n))
            return NULL;
        if (json_value_string(v, n, text, sizeof text))
            return "invalid netfilter mode";
        enum netfilter_mode mode;
        if (netfilter_mode_parse(text, &mode))
            return "invalid netfilter mode";
        char value[2] = {(char)('0' + mode), 0};
        set_value(w, "NetfilterMode", value, 1);
        return NULL;
    }
    if (!strcasecmp(key, "advertiseExitNode"))
        return NULL;
    if (!strcasecmp(key, "ServeConfigTemp"))
        return serve_schema_check(v, n) ? "invalid serve config" : NULL;
    return "unknown config field";
}

static int parse_static_endpoints(const char *v, size_t n, struct netaddr *endpoints)
{
    if (json_value_is_null(v, n))
        return 0;
    if (*v != '[')
        return -1;
    size_t cursor = 0, len;
    int count = 0;
    const char *item;
    while ((item = json_value_item(v, n, &cursor, &len))) {
        char text[NETADDR_PORT_TEXT_MAX];
        size_t used;
        if (json_value_is_null(item, len))
            continue;
        if (json_value_string_n(item, len, text, sizeof text, &used) || memchr(text, 0, used))
            return -1;
        if (!used)
            continue;
        struct netaddr addr;
        if (netaddr_parse_port(&addr, text))
            return -1;
        int i = 0;
        while (i < count && !netaddr_equal(&addr, &endpoints[i]))
            i++;
        if (i < count)
            continue;
        if (count == TAILCFG_MAX_ENDPOINTS)
            return -1;
        endpoints[count++] = addr;
    }
    return count;
}

/* authKey "file:<path>": the file's contents with surrounding whitespace trimmed (as
 * strings.TrimSpace), replacing key. -1, logged, when it cannot be read, holds a NUL, or the
 * key is longer than the bound. */
static int read_key_file(const char *config, char key[CONTROL_AUTHKEY_MAX])
{
    char file[CONTROL_AUTHKEY_MAX], chunk[256];
    memcpy(file, key + 5, CONTROL_AUTHKEY_MAX - 5);
    int fd = open(file, O_RDONLY | O_CLOEXEC), bad = fd < 0;
    size_t used = 0;
    ssize_t got = 0;
    while (!bad && ((got = read(fd, chunk, sizeof chunk)) > 0 || (got < 0 && errno == EINTR)))
        for (ssize_t i = 0; i < got && !bad; i++) {
            if (!chunk[i] || (used == CONTROL_AUTHKEY_MAX - 1 && !ascii_is_space(chunk[i])))
                bad = 1;
            else if ((used || !ascii_is_space(chunk[i])) && used < CONTROL_AUTHKEY_MAX - 1)
                key[used++] = chunk[i];
        }
    bad |= got < 0;
    if (fd >= 0)
        close(fd);
    while (used && ascii_is_space(key[used - 1]))
        used--;
    key[used] = 0;
    crypto_wipe(chunk, sizeof chunk);
    if (bad)
        log_printf("config %s: authKey %s: unreadable, or longer than this client's limit of "
                   "%d bytes",
                   config, file, CONTROL_AUTHKEY_MAX - 1);
    return -bad;
}

enum {
    CONFIG_SOURCE_UNAVAILABLE = 1
};

static int load(const char *path)
{
    size_t len;
    const char *text = !strcmp(path, IPN_CONFIG_VM_USER_DATA) ? ipn_config_read_vm(&len)
                                                              : ipn_config_read(path, &len);
    if (!text)
        return errno == ENOENT ? CONFIG_SOURCE_UNAVAILABLE : -1;
    size_t n;
    const char *version = json_value_member(text, len, "version", &n);
    char value[256];
    if (!version || json_value_string(version, n, value, sizeof value) ||
        strcmp(value, "alpha0") != 0)
        return -1;
    static char encoded[IPN_PREFS_JSON + 2048];
    struct json_w w;
    json_w_init(&w, encoded, sizeof encoded);
    json_obj(&w);
    set_value(&w, "WantRunning", "true", 4);
    set_value(&w, "AdvertiseServices", NULL, 0);
    set_value(&w, "RelayServerPort", NULL, 0);
    set_value(&w, "RelayServerStaticEndpoints", NULL, 0);
    size_t cursor = 0;
    char key[128], auth[CONTROL_AUTHKEY_MAX] = "";
    const char *v;
    int locked = 1, advertise_exit = 0;
    struct netaddr endpoints[TAILCFG_MAX_ENDPOINTS];
    int endpoint_count = 0;
    while ((v = json_value_next(text, len, &cursor, key, sizeof key, &n))) {
        if (!strcasecmp(key, "StaticEndpoints")) {
            endpoint_count = parse_static_endpoints(v, n, endpoints);
            if (endpoint_count < 0) {
                log_printf("config %s: invalid StaticEndpoints", path);
                return -1;
            }
            continue;
        }
        if ((!strcasecmp(key, "locked") || !strcasecmp(key, "advertiseExitNode")) &&
            !(json_value_is_null(v, n) || (n == 4 && !memcmp(v, LIT("true"))) ||
              (n == 5 && !memcmp(v, LIT("false")))))
            return -1;
        if (!strcasecmp(key, "locked"))
            locked = n != 5 || memcmp(v, LIT("false")) != 0;
        if (!strcasecmp(key, "authKey")) {
            if (json_value_is_null(v, n))
                auth[0] = 0;
            else if (json_value_string(v, n, auth, sizeof auth)) {
                log_printf("config %s: authKey: not a string, or longer than this client's limit "
                           "of %d bytes",
                           path, CONTROL_AUTHKEY_MAX - 1);
                return -1;
            }
        }
        if (!strcasecmp(key, "advertiseExitNode"))
            advertise_exit = n == 4 && !memcmp(v, LIT("true"));
        const char *err = translate(&w, key, v, n);
        if (err) {
            log_printf("config %s: %s: %s", path, key, err);
            return -1;
        }
    }
    if (!object_end(text, len, cursor))
        return -1;
    if (*auth)
        set_value(&w, "LoggedOut", "false", 5);
    json_obj_end(&w);
    struct ipn_prefs prefs;
    ipn_prefs_clear(&prefs, IPN_ROUTES_INPUT);
    ipn_prefs_mask mask = {0};
    if (w.overflow || ipn_prefs_parse(&prefs, mask, encoded, w.len))
        return -1;
    if (advertise_exit) {
        if (ipn_prefs_set_advertise_exit(&prefs, 1)) {
            log_printf("config %s: advertiseExitNode: too many advertised routes", path);
            return -1;
        }
        mask[IPF_ADVERTISE_ROUTES] = 1;
    }
    if (!strncmp(auth, LIT("file:")) && read_key_file(path, auth))
        return -1;
    if (ipn_edit_prefs_from_config(&prefs, mask))
        return -1;
    magic_set_static_endpoints(endpoints, (size_t)endpoint_count);
    ipn_config_lock = locked;
    memcpy(ipn_config_auth, auth, sizeof auth);
    return 0;
}

const char *ipn_configure(const char *path)
{
    ipn_config_path = NULL;
    ipn_config_lock = 0;
    ipn_config_auth[0] = 0;
    if (!path || !*path)
        return NULL;
    int optional = !strncmp(path, LIT("optional:"));
    if (optional)
        path += 9;
    int status = load(path);
    if (status)
        return optional && status == CONFIG_SOURCE_UNAVAILABLE ? NULL : "error loading config file";
    ipn_config_path = path;
    return NULL;
}

int ipn_config_reload(void)
{
    if (!ipn_config_path)
        return 0;
    return load(ipn_config_path) ? -1 : 1;
}
int ipn_config_active(void)
{
    return ipn_config_path != NULL;
}
const char *ipn_config_lock_error(void)
{
    return ipn_config_lock
        ? "can't reconfigure tailscaled when using a config file; config file is locked"
        : NULL;
}
const char *ipn_config_authkey(void)
{
    return *ipn_config_auth ? ipn_config_auth : NULL;
}

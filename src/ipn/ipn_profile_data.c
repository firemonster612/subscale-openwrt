/* The file store shared by pinned favorites and service client preferences. */
/* Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "ipn/ipn_profile_data.h"
#include "base/ascii.h"
#include "base/atomic_file.h"
#include "base/base64.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/log.h"
#include "ipn/ipn.h"
#include "proto/json_value.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PROFILE_PATH_MAX = 448,
    PROFILE_DATA_KEY_MAX = 32,
    PROFILE_DATA_FILE_MAX = ((IPN_PROFILE_DATA_MAX + 2) / 3) * 4 + 64
};

static char ipn_profile_data_root[IPN_STATE_PATH_CAP];
static char ipn_profile_data_id[IPN_PROFILE_KEY_MAX];
static char ipn_profile_data_file[PROFILE_DATA_FILE_MAX];
static const char *const profile_data_keys[IPN_PROFILE_DATA_COUNT] = {
#ifndef UTS_OMIT_FAVORITES
    [IPN_PROFILE_DATA_FAVORITES] = "favorites",
#endif
#ifndef UTS_OMIT_SERVICECLIENTPREFS
    [IPN_PROFILE_DATA_SERVICES] = "service-client-prefs",
#endif
};

static struct profile_data_store {
    size_t len;
    int open, present;
    char data[IPN_PROFILE_DATA_MAX];
} ipn_profile_data_stores[IPN_PROFILE_DATA_COUNT];

/* filepath.Dir cleans dot components without resolving symlinks. */
static void infer_root(const char *state)
{
    char *root = ipn_profile_data_root;
    size_t used = 0;
    const char *end = strrchr(state, '/');
    while (state < end) {
        const char *part = state + 1;
        size_t n = strcspn(part, "/");
        state = part + n;
        if (!n || (n == 1 && *part == '.'))
            continue;
        if (n == 2 && !memcmp(part, LIT(".."))) {
            while (used) {
                used--;
                if (root[used] == '/')
                    break;
            }
            continue;
        }
        root[used++] = '/';
        memcpy(root + used, part, n);
        used += n;
    }
    root[used] = 0;
    const char *base = strrchr(root, '/');
    if (!base || strcasecmp(base + 1, "tailscale") != 0)
        *root = 0;
}

void ipn_profile_data_set_root(const char *statedir, const char *state)
{
    fmt_copy(ipn_profile_data_root, sizeof ipn_profile_data_root, statedir);
    if (!*statedir && *state == '/')
        infer_root(state);
}

/* Only a component may come from the profile index in a saved state file. */
static int profile_path(char path[PROFILE_PATH_MAX], const char *key, const char *id)
{
    if (!*id)
        return -1;
    for (const char *p = id; *p; p++) {
        if (!ascii_is_alnum(*p) && *p != '-' && *p != '_')
            return -1;
    }
    char hex[PROFILE_DATA_KEY_MAX * 2 + 1];
    hex_encode(hex, (const uint8_t *)key, strlen(key));
    return fmt(path, PROFILE_PATH_MAX, "%s/profile-data/%s/%s/%s", ipn_profile_data_root, id, key,
               hex) >= PROFILE_PATH_MAX
        ? -1
        : 0;
}

static const char *open_store(struct profile_data_store *store, char path[PROFILE_PATH_MAX],
                              const char *key)
{
    char *base = strrchr(path, '/');
    *base = 0;
    if (fs_mkdir_all(path, 0700, NULL))
        return "creating profile data directory";
    *base = '/';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0 && errno != ENOENT)
        return "reading profile data store";
    char *file = ipn_profile_data_file;
    size_t used = 0;
    if (fd >= 0) {
        ssize_t n;
        while ((n = read(fd, file + used, PROFILE_DATA_FILE_MAX - used)) > 0)
            used += (size_t)n;
        close(fd);
        if (n < 0)
            return "reading profile data store";
    }
    if (!used)
        return atomic_file_write(path, LIT("{}"), 0600) ? "creating profile data store" : NULL;
    if (used == PROFILE_DATA_FILE_MAX || !json_value_object_or_null(file, used))
        return "invalid profile data store";
    const char *encoded = json_value_member(file, used, key, &used);
    if (!encoded)
        return NULL;
    if (!json_value_is_null(encoded, used) &&
        json_value_base64(encoded, used, (uint8_t *)store->data, sizeof store->data, &store->len))
        return "invalid profile data encoding";
    store->present = 1;
    return NULL;
}

void ipn_profile_data_activate(const char *id)
{
    if (!strcmp(ipn_profile_data_id, id))
        return;
    fmt_copy(ipn_profile_data_id, sizeof ipn_profile_data_id, id);
    for (size_t i = 0; i < IPN_PROFILE_DATA_COUNT; i++) {
        struct profile_data_store *store = &ipn_profile_data_stores[i];
        store->len = 0;
        store->present = 0;
        store->open = *id != 0;
        if (!*id || !*ipn_profile_data_root)
            continue;
        char path[PROFILE_PATH_MAX];
        const char *key = profile_data_keys[i];
        const char *error = profile_path(path, key, id) ? "invalid profile data path"
                                                        : open_store(store, path, key);
        if (error)
            log_printf("%s: building store for profile %s: %s", key, id, error);
        store->open = error == NULL;
    }
}

int ipn_profile_data_available(enum ipn_profile_data_key key)
{
    return ipn_profile_data_stores[key].open;
}

const char *ipn_profile_data_read(enum ipn_profile_data_key key, const char **data, size_t *len)
{
    const struct profile_data_store *store = &ipn_profile_data_stores[key];
    if (store->present) {
        if (!json_value_object_or_null(store->data, store->len))
            return "invalid profile data";
        const char *value = store->data;
        size_t n = ascii_trim_space(&value, store->len);
        if (!json_value_is_null(value, n)) {
            *data = store->data;
            *len = store->len;
            return NULL;
        }
    }
    *data = "{}";
    *len = sizeof "{}" - 1;
    return NULL;
}

const char *ipn_profile_data_write(enum ipn_profile_data_key key, const char *data, size_t len)
{
    if (len > IPN_PROFILE_DATA_MAX)
        return "profile data too large";
    struct profile_data_store *store = &ipn_profile_data_stores[key];
    if (!store->open)
        return "profile data store unavailable";
    if (store->present && store->len == len && !memcmp(store->data, data, len))
        return NULL;
    memcpy(store->data, data, len);
    store->len = len;
    store->present = 1;
    if (!*ipn_profile_data_root)
        return NULL;
    char path[PROFILE_PATH_MAX];
    const char *name = profile_data_keys[key];
    if (profile_path(path, name, ipn_profile_data_id))
        return "invalid profile data path";
    char *file = ipn_profile_data_file;
    size_t prefix = fmt(file, PROFILE_DATA_FILE_MAX, "{\n  \"%s\": \"", name);
    base64_encode(file + prefix, (const uint8_t *)data, len);
    size_t end = prefix + ((len + 2) / 3) * 4;
    static const char trailer[] = "\"\n}";
    memcpy(file + end, trailer, sizeof trailer);
    return atomic_file_write(path, file, end + sizeof trailer - 1, 0600) ? "saving profile data"
                                                                         : NULL;
}

void ipn_profile_data_delete(const char *id)
{
    if (!strcmp(ipn_profile_data_id, id))
        ipn_profile_data_activate("");
    if (!*ipn_profile_data_root)
        return;
    char path[PROFILE_PATH_MAX];
    for (size_t i = 0; i < IPN_PROFILE_DATA_COUNT; i++) {
        if (!profile_path(path, profile_data_keys[i], id)) {
            unlink(path);
            *strrchr(path, '/') = 0;
            rmdir(path);
            *strrchr(path, '/') = 0;
            rmdir(path);
        }
    }
}

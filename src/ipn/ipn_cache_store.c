/* Locate and prune the hex-named files in a profile's network map cache. */
#define _GNU_SOURCE
#include "ipn/ipn_cache_store.h"
#include "base/ascii.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/hex.h"
#include "base/lit.h"
#include "ipn/ipn.h"
#include "netmap/netmap.h"
#include "proto/json.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

const char *const ipn_cache_fixed_keys[CACHE_FIXED_COUNT] = {
    [CACHE_SELF] = "self",    [CACHE_MISC] = "msic",     [CACHE_DNS] = "dns",
    [CACHE_DERP] = "derpmap", [CACHE_FILTER] = "filter", [CACHE_SSH] = "ssh",
};

#define CACHE_PATH_CAP \
    (IPN_STATE_PATH_CAP + IPN_PROFILE_KEY_MAX + sizeof "/profile-data//netmap-cache")

static int cache_path(char path[CACHE_PATH_CAP], const char *profile)
{
    const char *root = ipn_var_root();
    if (!*root || !*profile) {
        errno = ENOENT;
        return -1;
    }
    for (const char *p = profile; *p; p++) {
        if (!ascii_is_alnum((unsigned char)*p) && *p != '-' && *p != '_') {
            errno = EINVAL;
            return -1;
        }
    }
    if (fmt(path, CACHE_PATH_CAP, "%s/profile-data/%s/netmap-cache", root, profile) >=
        CACHE_PATH_CAP) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

int ipn_cache_open(const char *profile, int create)
{
    char path[CACHE_PATH_CAP];
    if (cache_path(path, profile) || (create && fs_mkdir_all(path, 0700, NULL)))
        return -1;
    return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

int ipn_cache_remove_dir(const char *profile)
{
    char path[CACHE_PATH_CAP];
    if (cache_path(path, profile) || rmdir(path))
        return -1;
    /* When this is the only profile data directory, there is no other cleanup. */
    *strrchr(path, '/') = 0;
    (void)rmdir(path);
    return 0;
}

int ipn_cache_key(const char *name, char key[IPN_CACHE_KEY_CAP])
{
    size_t n = strlen(name);
    if (n >= IPN_CACHE_NAME_CAP || n % 2 || hex_decode((uint8_t *)key, name, n) ||
        memchr(key, 0, n / 2))
        return -1;
    key[n / 2] = 0;
    return 0;
}

int ipn_cache_name(char name[IPN_CACHE_NAME_CAP], const char *key)
{
    size_t n = strlen(key);
    if (n >= IPN_CACHE_KEY_CAP)
        return -1;
    hex_encode(name, (const uint8_t *)key, n);
    return 0;
}

int ipn_cache_user_referenced(const struct netmap *m, int64_t id)
{
    if (!id)
        return 0;
    if (netmap_self(m)->user == id)
        return 1;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p))
        if (p->user == id || p->sharer == id)
            return 1;
    return 0;
}

int ipn_cache_has_ssh(const struct netmap *m)
{
    return UTS_HAS_SSH && netmap_state(m)->ssh_policy.len;
}

static int wanted(const struct netmap *m, const char *key)
{
    if (!m)
        return 0;
    for (unsigned i = 0; i < CACHE_FIXED_COUNT; i++)
        if (!strcmp(key, ipn_cache_fixed_keys[i]))
            return i != CACHE_SSH || ipn_cache_has_ssh(m);
    if (!strncmp(key, LIT(IPN_CACHE_PEER_PREFIX))) {
        key += sizeof IPN_CACHE_PEER_PREFIX - 1;
        for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
             p = netmap_next(m, p))
            if (!strcmp(key, netmap_string(m, p->stable_id)))
                return 1;
    }
    if (!strncmp(key, LIT(IPN_CACHE_USER_PREFIX))) {
        key += sizeof IPN_CACHE_USER_PREFIX - 1;
        int64_t id;
        return !json_parse_i64(key, strlen(key), &id) && netmap_user(m, id) &&
            ipn_cache_user_referenced(m, id);
    }
    return 0;
}

int ipn_cache_prune(int dir, const struct netmap *m)
{
    int rc = 0;
    if (!m) {
        /* Without self, neither daemon can load any remaining records. */
        char self[IPN_CACHE_NAME_CAP];
        if (ipn_cache_name(self, ipn_cache_fixed_keys[CACHE_SELF]) ||
            (unlinkat(dir, self, 0) && errno != ENOENT))
            rc = -1;
    }
    int scan = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan < 0)
        return -1;
    DIR *entries = fdopendir(scan);
    if (!entries) {
        close(scan);
        return -1;
    }
    struct dirent *e;
    for (;;) {
        errno = 0;
        e = readdir(entries);
        if (!e) {
            if (errno)
                rc = -1;
            break;
        }
        char key[IPN_CACHE_KEY_CAP];
        if (!ipn_cache_key(e->d_name, key) && !wanted(m, key) && unlinkat(dir, e->d_name, 0) &&
            errno != ENOENT)
            rc = -1;
    }
    closedir(entries);
    return rc;
}

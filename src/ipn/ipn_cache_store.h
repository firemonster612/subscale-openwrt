/* The layout and bounded I/O of a profile's network map cache. */
#ifndef SUBSCALE_IPN_CACHE_STORE_H
#define SUBSCALE_IPN_CACHE_STORE_H
#include "base/byte_sink.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>

enum ipn_cache_section {
    CACHE_SELF,
    CACHE_MISC,
    CACHE_DNS,
    CACHE_DERP,
    CACHE_FILTER,
    CACHE_SSH,
    CACHE_FIXED_COUNT,
    CACHE_PEER = CACHE_FIXED_COUNT,
    CACHE_USER
};

extern const char *const ipn_cache_fixed_keys[CACHE_FIXED_COUNT];
#define IPN_CACHE_PEER_PREFIX "peer-"
#define IPN_CACHE_USER_PREFIX "user-"
enum {
    IPN_CACHE_KEY_CAP = 128,
    IPN_CACHE_NAME_CAP = 2 * (IPN_CACHE_KEY_CAP - 1) + 1
};

int ipn_cache_open(const char *profile, int create);
int ipn_cache_remove_dir(const char *profile);
int ipn_cache_key(const char *name, char key[IPN_CACHE_KEY_CAP]);
int ipn_cache_user_referenced(const struct netmap *m, int64_t id);
/* Whether the cache keeps an "ssh" record: the build has SSH and the map an SSHPolicy. */
int ipn_cache_has_ssh(const struct netmap *m);
int ipn_cache_name(char name[IPN_CACHE_NAME_CAP], const char *key);
int ipn_cache_read(void *ctx, byte_sink_fn *feed, void *feed_ctx);
int ipn_cache_write(int dir, const struct netmap *m, uint16_t home);
int ipn_cache_write_self(int dir, const struct netmap *m, uint16_t home);
int ipn_cache_write_delta(int dir, const struct netmap *m);
int ipn_cache_prune(int dir, const struct netmap *m);
#endif

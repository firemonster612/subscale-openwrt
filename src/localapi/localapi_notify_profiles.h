/* A watch's last delivered UserProfiles and the self identity they belong to. */
#ifndef SUBSCALE_LOCALAPI_NOTIFY_PROFILES_H
#define SUBSCALE_LOCALAPI_NOTIFY_PROFILES_H
#include <stddef.h>
#include <stdint.h>

struct json_w;
struct localapi_profile_entry;
struct localapi_notify_profiles {
    struct localapi_profile_entry *entries;
    size_t used, oldest;
    int64_t self, user;
    char stable_id[64];
    int have_self;
};

void localapi_profiles_clear(struct localapi_notify_profiles *p);
void localapi_profiles_self(struct localapi_notify_profiles *p, int64_t id, int64_t user,
                            const char *stable_id);
int localapi_profiles_changed(struct localapi_notify_profiles *p, int64_t id,
                              void (*write)(struct json_w *, const void *), const void *ctx);
#endif

/* Opaque desktop settings stored in the reference's per-profile file layout. */
#ifndef SUBSCALE_IPN_PROFILE_DATA_H
#define SUBSCALE_IPN_PROFILE_DATA_H
#include <stddef.h>

enum {
    IPN_PROFILE_DATA_MAX = 256 * 1024
};
#if !defined(UTS_OMIT_FAVORITES) || !defined(UTS_OMIT_SERVICECLIENTPREFS)
enum ipn_profile_data_key {
#ifndef UTS_OMIT_FAVORITES
    IPN_PROFILE_DATA_FAVORITES,
#endif
#ifndef UTS_OMIT_SERVICECLIENTPREFS
    IPN_PROFILE_DATA_SERVICES,
#endif
    IPN_PROFILE_DATA_COUNT
};

void ipn_profile_data_set_root(const char *statedir, const char *state);
void ipn_profile_data_activate(const char *id);
int ipn_profile_data_available(enum ipn_profile_data_key key);
/* An absent setting or profile reads as {}. Data is borrowed until the next write or switch. */
const char *ipn_profile_data_read(enum ipn_profile_data_key key, const char **data, size_t *len);
const char *ipn_profile_data_write(enum ipn_profile_data_key key, const char *data, size_t len);
void ipn_profile_data_delete(const char *id);
#else
static inline void ipn_profile_data_set_root(const char *statedir, const char *state)
{
    (void)statedir;
    (void)state;
}
static inline void ipn_profile_data_activate(const char *id)
{
    (void)id;
}
static inline void ipn_profile_data_delete(const char *id)
{
    (void)id;
}
#endif
#endif
